# Cybersecurity Roles

Course: SEC-100 (Cybersecurity Essentials) · Module 03 · Level 100 (OSCC-SEC)

> "Cybersecurity" is not one job. It is a whole department — often several — made of people who do
> very different work for the same goal: keeping an organisation's data and systems confidential,
> intact, and available (the CIA triad from Module 01). Some of those people break into systems on
> purpose. Some watch alarms all night. Some write policy, some read firewall rules, some reverse
> malware, and some never touch an attack at all and instead build defences into software before it
> ships. This module is a **map of the field**: who does what, how the roles fit together on an org
> chart, how offence and defence talk to each other, and which certifications (including OffSec's)
> point at which door. The goal is not to make you an expert in any one role — later modules and
> later courses do that — but to let you look at a job title or a team and know roughly what the
> work is. Module 39 picks up where this one stops: *how* to actually get hired into one of these
> roles. Here we only answer "what are the roles?"

## Learning objectives

By the end of this module you can:

1. Place the major cybersecurity functions on an organisational chart and name who they report to,
   from the **CISO** down to a **Tier 1 SOC analyst**.
2. Describe, in one or two sentences each, the day-to-day work of the core roles: **GRC**, **SOC
   analyst**, **incident responder (DFIR)**, **threat intelligence**, **threat hunter**, **detection
   engineer**, **vulnerability management**, **red team / penetration tester**, **blue team**,
   **purple team**, **application / product security**, and **security engineering / architecture**.
3. Classify any role as **operational**, **engineering**, or **governance** work, and explain why
   that distinction matters more than the "offence vs defence" split.
4. Explain how offensive and defensive roles depend on each other, and what a **purple team**
   exercise is.
5. Match a role to the **skills, tools, and certifications** typically expected of it, and say where
   OffSec's certifications (OSCP, OSWP, OSWA, OSWE, OSDA, and others) sit on that map.
6. Read a real job posting and identify which function it belongs to, even when the title is vague.

## Background

### The three lanes: operational, engineering, governance

The most useful way to sort cybersecurity work is **not** offence versus defence. It is *what kind of
activity the role does day to day*:

- **Operational (run) roles** react to what is happening right now. A SOC analyst triaging an alert,
  an incident responder containing a breach, a threat hunter chasing a hypothesis — their clock is
  minutes to days. The work recurs: new alerts arrive every shift.
- **Engineering (build) roles** build and tune the systems that the operational roles use, or that
  protect the business directly. A detection engineer writing the rule that *generates* the alert, a
  security engineer hardening a cloud account, an application security engineer fixing a class of bug
  in code — their clock is days to months, and the output is a durable artefact (a rule, a pipeline,
  a patched library).
- **Governance (plan/assure) roles** decide what "secure enough" means and prove it to outsiders.
  GRC analysts, risk managers, auditors, and the CISO set policy, map the organisation to frameworks
  like NIST CSF and ISO 27001 (Module 02), choose which risks to accept, and answer the regulator or
  the customer's security questionnaire. Their clock is quarters to years, and their output is
  documents and decisions.

Almost every role is a blend, but one lane usually dominates, and that tells you what the job will
actually feel like. A penetration tester and a SOC analyst are both "technical security," but one is
project-based engineering-flavoured offence and the other is shift-based operational defence — very
different lives.

### Offence, defence, and the colours

The older split is by **colour**, borrowed from military exercises:

- **Red team** — the attackers. They simulate a real adversary to find what actually breaks.
- **Blue team** — the defenders. They detect, respond to, and recover from attacks.
- **Purple team** — not a separate team so much as a *way of working*: red and blue in the same room,
  red launching a technique and blue checking in real time whether their tooling caught it, then both
  tuning until it does. Purple teaming turns an adversarial audit into a feedback loop.

A healthy security organisation needs both colours, and they are **symbiotic, not rival**: offence
exists to make defence better. Every finding a red team produces is a to-do item for a blue team or
an engineering team. Every detection a blue team builds raises the bar the next red team has to clear.

### Where the roles sit: a sample org chart

Small organisations collapse all of this into one or two people ("the security person"). Large ones
spread it across dozens. A mid-to-large layout looks roughly like this:

```
                         ┌──────────────────────────┐
                         │  CISO (Chief Information  │
                         │     Security Officer)     │   <- governance / leadership
                         └────────────┬─────────────┘
          ┌───────────────┬───────────┼────────────────┬──────────────────┐
          │               │           │                │                  │
   ┌──────▼──────┐ ┌──────▼─────┐ ┌───▼──────────┐ ┌───▼─────────┐ ┌──────▼───────┐
   │ GRC / Risk  │ │  Security  │ │ Security Ops  │ │  Offensive  │ │  Product /   │
   │ & Compliance│ │ Engineering│ │  Center (SOC) │ │  Security   │ │  AppSec      │
   │ (governance)│ │ & Arch.    │ │ (operational) │ │ (red team)  │ │ (engineering)│
   └─────────────┘ │(engineering│ └───┬───────────┘ └─────────────┘ └──────────────┘
                   └────────────┘     │
                     ┌────────────────┼───────────────┬───────────────┐
                     │                │               │               │
              ┌──────▼─────┐  ┌───────▼──────┐ ┌───────▼──────┐ ┌──────▼───────┐
              │ Tier 1/2/3 │  │  Incident    │ │   Threat     │ │  Detection   │
              │  Analysts  │  │  Response /  │ │ Intelligence │ │  Engineering │
              │            │  │    DFIR      │ │              │ │              │
              └────────────┘  └──────────────┘ └──────────────┘ └──────────────┘
```

Reporting lines vary wildly between companies — vulnerability management might live under the SOC, under
security engineering, or under IT; the red team might report straight to the CISO to stay independent.
Treat the chart as *one common shape*, not a rule.

## Technique walkthroughs

One section per function. For each: **what they own**, a **day in the life**, **core skills/tools**,
and **certifications that signal it** (OffSec certs in **bold**).

### Security leadership — the CISO and deputies

- **Owns:** the whole security programme, its budget, and the risk decisions the board cares about.
  Translates technical risk into business language ("if we don't fund MFA, here is the expected loss").
- **Day in the life:** meetings, not keyboards. Budget planning, board reporting, approving policy,
  handling the fallout of an incident, hiring. A deputy/BISO (Business Information Security Officer)
  carries this into a specific business unit.
- **Skills/tools:** risk management, communication, knowledge of frameworks and regulation, enough
  technical depth to not be fooled. The "tool" is the org chart and the budget.
- **Certs:** CISSP, CISM, CCISO. Not a role you enter directly — people reach it after years in the
  lanes below.

### Governance, Risk, and Compliance (GRC)

- **Owns:** policy, the mapping of the organisation to frameworks (NIST CSF, ISO 27001, SOC 2, PCI DSS,
  HIPAA, GDPR), audit evidence, vendor/third-party risk reviews, and the risk register.
- **Day in the life:** writing and reviewing policy; filling in and reviewing security questionnaires;
  running an internal audit against a control checklist; chasing engineers for evidence that a control
  really is in place; scoring and tracking risks so leadership can decide to accept, transfer, or fix.
- **Skills/tools:** the frameworks themselves, spreadsheets and GRC platforms (ServiceNow IRM,
  Vanta, Drata, OneTrust), clear writing, and comfort with ambiguity. Often **little or no hacking**.
- **Certs:** CISA, CRISC, ISO 27001 Lead Auditor/Implementer, CISSP. A common entry point for people
  from audit, compliance, or project-management backgrounds.

### Security Operations Center (SOC) analyst

- **Owns:** the alert queue. The SOC is the 24/7 "front desk" that watches the SIEM and decides which
  alerts are nothing, which are real, and which to escalate.
- **Day in the life:** tiered.
  - **Tier 1** triages alerts: open the alert, gather context, close the false positives, escalate
    the rest. High volume, often shift work.
  - **Tier 2** investigates the escalations: pivot across logs, decide if it is a real incident.
  - **Tier 3** handles the hardest cases and often overlaps with threat hunting and IR.
- **Skills/tools:** reading logs, a SIEM (Splunk, Microsoft Sentinel, Elastic), EDR consoles
  (CrowdStrike, Defender, SentinelOne), the MITRE ATT&CK framework as a shared vocabulary, and the
  patience to tell signal from noise.
- **Certs:** **OSDA (SOC-200)**, CompTIA Security+ and CySA+, Blue Team Level 1 (BTL1), GCIH. A Tier 1
  SOC analyst is one of the most common first security jobs, and exactly where OSCC-SEC aims learners.

### Incident response and DFIR

- **Owns:** what happens once an alert is confirmed to be a real breach. **Incident Response (IR)**
  runs the containment-to-recovery playbook; **Digital Forensics (DF)** reconstructs *what happened*
  from disk, memory, and log evidence. Together: **DFIR**.
- **Day in the life:** quiet until it is not. Between incidents: writing and rehearsing playbooks,
  tabletop exercises. During one: isolating hosts, pulling memory and disk images, building a timeline,
  identifying patient zero and scope, coordinating with legal/PR/leadership, then writing the after-
  action report. Follows a lifecycle like NIST SP 800-61 (prepare → detect/analyse → contain/eradicate/
  recover → post-incident).
- **Skills/tools:** forensic suites (Autopsy, Volatility for memory, KAPE, FTK/EnCase), log analysis,
  calm under pressure, chain-of-custody discipline, strong writing.
- **Certs:** GCFA, GCIH, GNFA, **OSDA** (shares ground), CHFI.

### Threat intelligence (CTI)

- **Owns:** knowledge of *who* might attack the organisation and *how*. Turns raw data (feeds, dark-web
  chatter, malware samples, ISAC reports) into intelligence the rest of the org can act on.
- **Day in the life:** tracking threat actors and campaigns, mapping them to MITRE ATT&CK, producing
  IOCs (indicators of compromise) for the SOC to hunt, and writing briefings for leadership ("this
  ransomware crew is now hitting our sector; here is what they do").
- **Skills/tools:** OSINT, MISP/OpenCTI threat-intel platforms, the Diamond Model and the Cyber Kill
  Chain, and analytical writing. Strategic, operational, and tactical flavours exist.
- **Certs:** GCTI, and vendor/analyst certifications; strong overlap with analysis and research skills.

### Threat hunting

- **Owns:** finding the attacker the alerts *missed*. Starts from a hypothesis ("if an adversary were
  living off the land here, I would see X") rather than from an alert.
- **Day in the life:** forming hypotheses from ATT&CK and threat intel, querying EDR/SIEM data for
  faint signals, and — crucially — handing every confirmed gap to detection engineering so it becomes
  an automated alert next time.
- **Skills/tools:** deep knowledge of normal vs abnormal on the network, query languages (KQL, SPL),
  EDR telemetry, ATT&CK. An advanced operational role, usually not an entry point.
- **Certs:** GCTI, GCFA, **OSDA**, and the TH-200 track OffSec publishes for hunting.

### Detection engineering

- **Owns:** the rules that *make* alerts fire. If the SOC is the smoke detector's ear, detection
  engineering builds and tunes the smoke detectors.
- **Day in the life:** writing detection logic (Sigma rules, YARA signatures, SIEM correlation
  searches, EDR custom rules), testing them against real attack telemetry, and relentlessly cutting
  false positives so analysts are not drowned. A clear **engineering/build** role serving an
  operational one.
- **Skills/tools:** Sigma, YARA, KQL/SPL, detection-as-code in Git, ATT&CK, and an attacker's-eye view
  of what behaviour to look for. This is where purple teaming pays off.
- **Certs:** **OSDA**, GCDA, plus strong scripting; often grown from SOC analysts who like to build.

### Vulnerability management

- **Owns:** the lifecycle of *known* weaknesses: discover them (scanners), rate them (CVSS, exploit
  availability, business context), get them fixed, and verify. Different from a penetration test — this
  is the continuous, programmatic side (Module 26 covers it in depth).
- **Day in the life:** running and interpreting scanner output (Nessus, Qualys, OpenVAS), prioritising
  the flood (not every CVSS 9.8 matters equally to *your* business), chasing patch owners, tracking
  SLAs, and reporting the trend to leadership.
- **Skills/tools:** vulnerability scanners, CVE/CVSS/EPSS, asset inventory, patch management, and the
  diplomacy to get other teams to actually patch. A blend of operational and governance work.
- **Certs:** Security+, CySA+, vendor scanner certifications; overlaps with GRC and SOC.

### Offensive security — penetration testing and red teaming

- **Owns:** finding and *demonstrating* exploitable weaknesses before a real attacker does.
  - A **penetration test** is scoped and time-boxed: "test this app / this network / this cloud account
    and report every exploitable flaw."
  - A **red team engagement** is goal-oriented and stealthy: "get to the crown-jewel data however you
    can, and let's see if the blue team notices." It tests *detection and response*, not just the
    vulnerabilities.
- **Day in the life:** reconnaissance and enumeration (Module 18), exploitation, privilege escalation,
  lateral movement, and — the part beginners underestimate — writing the report. A pentester spends as
  much time documenting findings and remediation advice as hacking.
- **Skills/tools:** Kali Linux, Burp Suite, Nmap, Metasploit, BloodHound, scripting (Python/PowerShell,
  Modules 08-09), and deep OS internals. Specialisations: network, web, cloud, wireless, mobile, hardware.
- **Certs:** this is OffSec's heartland. **OSCP (PEN-200)** for network/host penetration testing;
  **OSWA (WEB-200)** and **OSWE (WEB-300)** for web application assessment (black-box and white-box
  respectively); **OSWP (PEN-210)** for wireless; **OSEP**, **OSED**, **OSEE** for advanced evasion,
  exploit development, and expert-level work; **OSCP+** / the broader tracks for breadth. Also GPEN,
  GWAPT, CRTP/CRTO, eJPT, PNPT. OSCP is the de-facto signal for an entry-to-mid pentest role.

### Application and product security (AppSec / ProdSec)

- **Owns:** the security of the software the company *builds*, across its whole development lifecycle
  (SDLC). AppSec reviews a given application; ProdSec embeds security into a product team or line.
- **Day in the life:** threat-modelling a new feature, reviewing code and designs, triaging SAST/DAST/
  SCA findings, running a bug-bounty programme, teaching developers secure coding, and shifting security
  "left" so bugs are caught in the IDE, not in production. Heavily **engineering** and collaborative.
- **Skills/tools:** at least one programming language well, SAST/DAST/SCA tooling (Semgrep, Snyk, Burp),
  the OWASP Top 10 and ASVS, CI/CD, and the diplomacy to work *with* developers. **DevSecOps** is the
  pipeline-automation flavour of this.
- **Certs:** **OSWE (WEB-300)** for code-level web exploitation, GWEB, CSSLP, plus developer credentials.
  Module 35 (Software Engineering Security) is the SEC-100 on-ramp.

### Security engineering and architecture

- **Owns:** building and designing the defences themselves. **Engineers** deploy and run security
  tooling (IAM, firewalls, EDR, SIEM pipelines, cloud guardrails); **architects** design how security
  is built into systems from the start, set standards, and review designs.
- **Day in the life (engineer):** standing up logging pipelines, writing infrastructure-as-code
  guardrails, configuring SSO/MFA, hardening cloud accounts, automating away toil.
- **Day in the life (architect):** reviewing proposed designs, writing reference architectures and
  standards, choosing where controls go (Zero Trust, network segmentation), and saying "no, but here
  is a secure way to do it."
- **Skills/tools:** systems and network depth, cloud platforms (AWS/Azure/GCP), IaC (Terraform),
  scripting, and design judgement. Cloud security engineering is a fast-growing sub-field.
- **Certs:** cloud certifications (AWS/Azure/GCP security specialties), CISSP-ISSAP (architecture),
  SABSA, and strong infrastructure backgrounds. Modules 13/37 (cloud) are the SEC-100 on-ramp.

### How the roles pass work to each other

```
 Threat Intel ──(IOCs, TTPs)──▶ Threat Hunting ──(confirmed gaps)──▶ Detection Engineering
      │                                                                      │
      └──(adversary context)──▶ Red Team ──(findings)──▶ AppSec / Sec Eng ───┤ (new detections
                                   │                                         │  + fixes)
                                   └──(attack telemetry)──▶ Blue Team / SOC ◀─┘
 SOC ──(confirmed breach)──▶ Incident Response / DFIR ──(lessons)──▶ GRC / CISO ──(policy, budget)
 Vuln Mgmt ──(prioritised weaknesses)──▶ IT / Eng ──(patches)──▶ verify ──▶ GRC (risk register)
```

The arrows are the point of the whole field: no role is an island, and **offence feeds defence**.

## Tools reference

These are the *categories* a beginner should recognise, not master. Each line: category — one example
— the role that lives in it.

| Category | Example tool | Primary role |
|----------|-------------|--------------|
| SIEM (log aggregation + alerting) | Splunk, Microsoft Sentinel, Elastic | SOC, detection eng |
| EDR/XDR (endpoint telemetry + response) | CrowdStrike, Defender, SentinelOne | SOC, IR, hunting |
| Vulnerability scanner | Nessus, Qualys, OpenVAS | Vulnerability management |
| Offensive toolkit (OS) | Kali Linux | Pentest / red team |
| Web proxy / scanner | Burp Suite, OWASP ZAP | Pentest (web), AppSec |
| Network mapper | Nmap | Pentest, blue team inventory |
| Exploitation framework | Metasploit | Pentest / red team |
| AD attack-path mapping | BloodHound | Red team, defenders |
| Forensics / memory analysis | Autopsy, Volatility, KAPE | DFIR |
| Detection-as-code | Sigma, YARA | Detection engineering |
| Threat-intel platform | MISP, OpenCTI | Threat intelligence |
| SAST / DAST / SCA | Semgrep, Snyk | AppSec / DevSecOps |
| GRC / compliance platform | Vanta, Drata, ServiceNow IRM | GRC |
| Shared vocabulary | MITRE ATT&CK | Every role |

MITRE ATT&CK deserves a special note: it is the common language that lets a threat-intel analyst, a
red teamer, a detection engineer, and a SOC analyst all describe the same attacker behaviour the same
way (e.g. `T1059` Command and Scripting Interpreter). Learning it early pays off in every lane.

## Common pitfalls

- **Thinking cybersecurity is only hacking.** Offensive roles are a minority of the field and most of
  them are advertised as mid-level. The largest number of openings — and the usual front door — are
  operational/defensive and engineering roles (SOC, IT with security duties, GRC, cloud/sec eng).
- **Believing you must pick offence or defence forever.** The operational/engineering/governance lane
  matters more, and people move between colours. A pentester who understands detection is more valuable,
  not less.
- **Collecting certifications as a substitute for skill.** A cert signals a role; it is not the role.
  OSCP matters because it is a hands-on exam, not because of the letters. Match the cert to the lane you
  want, and only after you can do the work.
- **Confusing penetration testing with vulnerability management.** A pentest is a scoped, point-in-time
  project that *demonstrates* exploitability; vuln management is a continuous programme that *tracks and
  fixes* known weaknesses at scale. Different rhythms, different teams.
- **Confusing red teaming with penetration testing.** A pentest finds as many vulnerabilities as
  possible, loudly. A red team pursues one objective quietly to test whether the blue team detects it.
- **Assuming the org chart is universal.** In a 50-person company one person is "all of the above." Read
  the *responsibilities*, not the title.
- **Overlooking GRC and architecture as "not technical."** They are different-technical. GRC decides
  which risks get funded; architecture decides where the controls go. Both shape everything the hands-on
  roles can do.

## Detection and mitigation

This module has no attack to detect. The equivalent skill at Level 100 is **reading the field
accurately** — defending yourself against the myths and hype that distort it:

- **Myth: "entry-level means you start as a penetration tester."** Reality: most people start in a SOC,
  in IT with security duties, in GRC, or in a junior engineering role, and specialise later. OSCC-SEC
  is explicitly aimed at those first roles.
- **Myth: "more certs = better candidate."** Reality: a hiring manager wants evidence you can do *that
  team's* work. One relevant, hands-on cert plus a demonstrable project beats a wall of logos.
- **Myth: "defence is boring, offence is the real skill."** Reality: detection engineering, DFIR, and
  threat hunting are deeply technical and in high demand; a good red teamer is judged partly by how
  well they help the blue team improve.
- **How to verify a role's real shape:** read five live job postings for the title, ignore the
  marketing, and list the *verbs* (triage, write policy, exploit, tune rules, image disks). The verbs
  tell you the lane. You will do exactly this in the lab.
- **Mapping to frameworks:** the NIST CSF functions (Govern, Identify, Protect, Detect, Respond,
  Recover) map almost one-to-one onto the lanes — Govern/Identify ≈ GRC and architecture; Protect ≈
  engineering/AppSec; Detect ≈ SOC/hunting/detection eng; Respond/Recover ≈ IR/DFIR. If you learned
  Module 02, you already have a scaffold for this module.

## Key takeaways

- Cybersecurity is a department of many roles, best sorted by **lane** — operational (run),
  engineering (build), governance (plan/assure) — not just by offence vs defence.
- The **colours** (red/blue/purple) describe attack simulation, defence, and the feedback loop between
  them. Offence exists to make defence better; every finding is someone's to-do item.
- Core functions: **CISO/leadership, GRC, SOC, IR/DFIR, threat intel, threat hunting, detection
  engineering, vulnerability management, offensive (pentest/red team), AppSec/ProdSec, and security
  engineering/architecture.** You should be able to describe each in a sentence.
- Each role has a typical skill set, tool set, and set of signalling certs. **MITRE ATT&CK** is the
  shared language across all of them.
- OffSec's certs map onto the offensive and defensive lanes: **OSCP** (network pentest), **OSWA/OSWE**
  (web), **OSWP** (wireless), **OSEP/OSED/OSEE** (advanced offence), **OSDA** (defensive/SOC/hunting),
  with **OSCC-SEC** (this course) as the entry-level launchpad into the early-career roles.
- Most people **enter** through operational and engineering roles and specialise over time; the right
  first step is matching your interests to a lane and building the one skill that lane rewards.

## Further reading

- NIST Cybersecurity Framework (CSF) 2.0 — the Govern/Identify/Protect/Detect/Respond/Recover functions:
  https://www.nist.gov/cyberframework
- NIST SP 800-61 Rev. 2/3, *Computer Security Incident Handling Guide* (the IR lifecycle):
  https://csrc.nist.gov/pubs/sp/800/61/r2/final
- NICE Workforce Framework for Cybersecurity (NIST SP 800-181) — the US government's catalogue of
  cybersecurity work roles, tasks, knowledge, and skills: https://niccs.cisa.gov/workforce-development/nice-framework
- MITRE ATT&CK — the shared taxonomy of adversary tactics and techniques: https://attack.mitre.org/
- MITRE D3FEND — the defensive counterpart taxonomy: https://d3fend.mitre.org/
- SANS Cyber Security Skills Roadmap (career/skill mapping): https://www.sans.org/cyber-security-skills-roadmap/
- OffSec certifications overview and role pages: https://www.offsec.com/certifications/ and
  https://www.offsec.com/cybersecurity-roles/
- (ISC)² CISSP/CISM and ISACA CISA/CRISC exam outlines, for the governance and leadership lanes
  (vendor pages) — read the domain lists, not the marketing.
