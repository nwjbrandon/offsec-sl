# Cybersecurity Frameworks and Standards

Organizations do not invent their security program from scratch. Instead they lean on
published **frameworks** and **standards** that collect decades of hard-won lessons into
structured, reusable guidance. This module explains what those documents are, how they differ
from each other, and how a beginner can read a real security problem and point to the part of a
framework that addresses it.

This is a Level 100 module. The goal is not to make you an auditor; it is to make the acronyms
(NIST CSF, ISO 27001, CIS Controls, PCI DSS, SOC 2, GDPR, HIPAA) stop being a wall of noise so
you can follow a security conversation and look things up with confidence.

## Learning objectives

By the end of this module you will be able to:

1. Define and distinguish the terms **framework**, **standard**, **control**, **regulation**, and
   **compliance**, and explain how they relate.
2. Describe the six functions of the NIST Cybersecurity Framework (Govern, Identify, Protect,
   Detect, Respond, Recover) and classify a security activity under the right function.
3. Summarize the purpose and scope of the major frameworks and standards: NIST CSF, NIST SP 800-53
   and SP 800-171, ISO/IEC 27001 and 27002, the CIS Critical Security Controls, PCI DSS, and
   SOC 2.
4. Identify when a privacy or sector regulation such as GDPR or HIPAA applies to an organization.
5. Explain how a single technical control maps across several frameworks, and why compliance is
   related to but not the same as security.
6. Given a fictional organization and a list of security gaps, map each gap to the correct NIST CSF
   function and an appropriate CIS Control, and choose the framework or regulation that fits a
   business situation.

## Background

### Why frameworks exist

Imagine being told "go make the company secure." Where would you start? The problem is huge, every
organization is different, and no single person remembers every precaution that matters. A
**cybersecurity framework** solves this by giving you a checklist-shaped map: a structured,
widely-reviewed set of outcomes and activities that, taken together, add up to a defensible
security program. You do not have to be right from memory; you follow the map and adapt it.

Frameworks give organizations four concrete benefits:

- **Completeness.** It is easy to protect what you think about and forget the rest. A framework
  reminds you about the whole surface: people, process, and technology; prevention *and* recovery.
- **A common language.** When a vendor, an auditor, an insurer, and your own team all say
  "we need access control under ISO 27001 Annex A 5.15," they mean the same thing. Frameworks let
  different organizations compare themselves on the same terms.
- **Proof for outsiders.** Customers, regulators, and cyber-insurers want evidence that you are
  careful. Aligning to a recognized framework, and in some cases getting formally certified or
  audited against it, is that evidence.
- **Prioritization.** Good frameworks help you decide what to do *first* when you cannot do
  everything at once.

### The vocabulary: framework vs. standard vs. control vs. regulation

These four words are used loosely in conversation, but they mean different things. Getting them
straight is the single most useful thing in this module.

```
REGULATION   A law or rule imposed by a government or industry body. Mandatory.
   |         Says WHAT outcome is required and penalizes failure. (e.g. GDPR, HIPAA, PCI DSS*)
   |
FRAMEWORK    A structured, high-level model for organizing a security program.
   |         Says WHAT areas to cover and HOW to think about them, usually voluntary.
   |         (e.g. NIST Cybersecurity Framework)
   |
STANDARD     A detailed, often formally published specification you can be measured or
   |         certified against. More prescriptive than a framework.
   |         (e.g. ISO/IEC 27001, NIST SP 800-53)
   |
CONTROL      A single, specific safeguard that reduces risk. The concrete thing you implement.
             (e.g. "enforce multi-factor authentication on all remote access")
```

A useful way to hold it in your head:

- A **control** is one brick: "require MFA," "encrypt backups," "review logs daily."
- A **framework** is the blueprint that tells you which rooms the house needs.
- A **standard** is the building code: a published, testable specification. Many standards are
  essentially large, organized catalogs of controls.
- A **regulation** is the law that says you must have a house that meets code, and fines you if
  you do not.

The lines blur in practice. NIST CSF is called a framework but references specific controls.
ISO 27001 is a standard you can be *certified* against, and it points to the control catalog in
ISO 27002. PCI DSS (the asterisk above) is technically a private industry standard, but because
the card brands contractually *require* it, most people experience it as a regulation. Do not
get hung up on perfectly sorting every document into one bucket; the value is in recognizing
roughly what kind of thing you are looking at and therefore what it is for.

```
          less prescriptive  <-------------------------->  more prescriptive
  NIST CSF (framework)   ISO 27001 (mgmt standard)   CIS Controls / 800-53 (control catalog)   PCI DSS (rulebook)
```

### Compliance is not the same as security

**Compliance** means you can demonstrate that you meet the requirements of a framework, standard,
or regulation, usually to an auditor. It is a snapshot, measured against a checklist, often once a
year.

**Security** is the actual, ongoing state of being hard to compromise.

These overlap heavily but are not identical, and the gap between them matters:

- You can be **compliant but insecure.** A checklist might say "antivirus must be installed." You
  install it, tick the box, and pass the audit — but it is misconfigured, out of date, and an
  attacker walks past it. The box is green; the door is open.
- You can be **secure but not (yet) compliant.** A small startup might have excellent engineering
  hygiene and genuinely good security, but no written policies, no evidence trail, and no SOC 2
  report — so it cannot *prove* it to a customer and fails the audit.

The practical lesson for a new practitioner: treat compliance as the **floor, not the ceiling**.
Frameworks encode a sensible minimum. Clearing the minimum is necessary but never sufficient.
Teams that chase only the green checkmark ("checkbox security") tend to get breached and pass
their audit in the same quarter.

### How controls map across frameworks

Because every framework is trying to describe good security, they overlap enormously. The same
real-world safeguard shows up in all of them under different names and numbers. "Require
multi-factor authentication," for example, appears as:

| Framework / standard | Where MFA lives (illustrative) |
|----------------------|-------------------------------|
| NIST CSF             | Protect (PR) — Identity Management & Access Control |
| NIST SP 800-53       | IA-2 (Identification and Authentication) |
| ISO/IEC 27001/27002  | Annex A 5.17 / 8.5 (authentication information, secure authentication) |
| CIS Controls v8      | Control 6 (Access Control Management) |
| PCI DSS v4.0         | Requirement 8 (Identify users and authenticate access) |

This overlap is why **crosswalks** (also called mappings) exist: tables that line up the controls
of one framework against another. An organization implements a control *once* and then claims
credit for it under every framework it needs to satisfy. NIST publishes machine-readable mappings
through the **National Online Informative References (OLIR)** program, and CIS publishes crosswalks
from its controls to NIST CSF, ISO 27001, PCI DSS, and more. The takeaway for you: do not picture a
company doing five separate, unrelated security projects for five frameworks. Picture one set of
controls, described five different ways.

## Technique walkthroughs

This is a conceptual module, so the "techniques" are reading techniques: how to look at each major
document and quickly understand what it is for and when you would reach for it.

### The NIST Cybersecurity Framework (CSF)

**What it is.** A voluntary, high-level framework published by the U.S. National Institute of
Standards and Technology. It is deliberately not a checklist of specific controls; it is a way to
*organize and talk about* an entire security program. It is probably the single most useful mental
model for a beginner because it is small, memorable, and maps cleanly onto everything else.

**The structure.** CSF is built around a small number of **Functions**, each broken into
**Categories** and **Subcategories**. The original 2014 version (and the widely-cited v1.1 from
2018) had five functions. **CSF 2.0, released in 2024, added a sixth function, Govern, and wraps it
around the other five** to stress that security is a leadership and risk-management responsibility,
not just an IT task.

```
                       +---------------------+
                       |       GOVERN        |   (CSF 2.0, 2024)
                       |  strategy, roles,   |
                       |  policy, oversight  |
                       +----------+----------+
                                  |
        +-----------+-----------+-+---------+-----------+-----------+
        |           |           |           |           |
    IDENTIFY     PROTECT      DETECT      RESPOND     RECOVER
   know what   put up the    notice an    contain &   restore
   you have &  safeguards    attack        handle it  operations
   its risks
```

The six functions, in plain language:

- **Govern (GV):** Who is accountable? What is our risk appetite, our policy, our strategy? This
  function was added in 2024 to make clear that the other five only work if leadership sets
  direction and owns the risk.
- **Identify (ID):** Know your environment. What assets, data, systems, suppliers, and people do we
  have, and what are the risks to them? You cannot protect what you do not know about.
- **Protect (PR):** Put safeguards in place: access control, training, data encryption, secure
  configuration, maintenance.
- **Detect (DE):** Notice that something bad is happening: monitoring, logging, alerting.
- **Respond (RS):** Act on a detected incident: contain it, investigate, communicate, mitigate.
- **Recover (RC):** Restore normal operations and learn from what happened: backups, recovery
  plans, post-incident improvement.

**When to reach for it.** Use CSF when you need to *assess where an organization stands* and
communicate it to non-specialists and executives. Its superpower is giving a shared, jargon-light
structure. "We're strong on Protect but we have almost nothing under Detect and Recover" is a
sentence a board can act on. CSF also defines **Tiers** (how mature/rigorous the program is,
Partial through Adaptive) and **Profiles** (your current state vs. your target state), which let
an organization describe a roadmap.

**Walkthrough — classifying an activity.** Suppose a company deploys a tool that emails the
security team whenever a laptop's antivirus is disabled. Which function? It does not prevent the
disabling (not Protect) and it does not recover anything (not Recover) — it *notices and alerts*,
so it belongs under **Detect**. Now suppose they also write a playbook for what to do when that
alert fires: that playbook is **Respond**. Learning to make these calls is exactly what the lab
practices.

### NIST SP 800-53 and SP 800-171

Where CSF is the high-level map, NIST **Special Publications** are the detailed control catalogs.

- **SP 800-53** ("Security and Privacy Controls for Information Systems and Organizations") is a
  very large catalog of specific controls, organized into families (Access Control "AC",
  Audit "AU", Incident Response "IR", and so on). It is mandatory for U.S. federal information
  systems (under FISMA) and is the gold-standard reference catalog that many other frameworks
  borrow from. Think of it as the giant, authoritative "parts bin" of controls.
- **SP 800-171** ("Protecting Controlled Unclassified Information in Nonfederal Systems") is a
  trimmed-down subset aimed at *private companies that handle sensitive U.S. government data*
  (for example, defense contractors). It is the backbone of the U.S. Department of Defense's CMMC
  program. If you ever work with a company in the federal supply chain, this is the one you will
  hear about.

**When to reach for them.** You reach for 800-53/800-171 when you need the precise, auditable
*wording of individual controls*, or when a U.S. government contract requires them. A beginner
rarely reads these cover to cover; you look up a specific control family.

### ISO/IEC 27001 and 27002

These are the dominant *international* standards, published jointly by ISO and IEC.

- **ISO/IEC 27001** specifies the requirements for an **Information Security Management System
  (ISMS)** — essentially, a documented, risk-driven *management process* for security. Its key
  idea is that security is a continuous cycle (plan, do, check, act), not a one-time project. An
  organization can be formally **certified** against 27001 by an accredited auditor, which is why
  you will see companies advertise "ISO 27001 certified."
- **ISO/IEC 27002** is the companion *guidance* document: a catalog of controls (the "Annex A"
  controls) with explanation of how to implement them. The current edition reorganized the controls
  into four themes — Organizational, People, Physical, and Technological.

**When to reach for them.** ISO 27001 is the common choice for organizations that want an
internationally recognized *certification* to show customers, especially outside the U.S. Where a
U.S. federal agency expects 800-53, a European or global enterprise typically expects ISO 27001.

### CIS Critical Security Controls

The **CIS Controls** (maintained by the Center for Internet Security, currently v8.1) are a
prioritized, prescriptive, and refreshingly concrete list of **18 controls** (e.g. "Inventory and
Control of Enterprise Assets," "Data Protection," "Access Control Management," "Malware Defenses").
Each control is broken into specific **Safeguards**.

Two features make CIS especially beginner-friendly:

- **Prioritization built in.** The controls are grouped into **Implementation Groups (IG1, IG2,
  IG3)**. IG1 is "basic cyber hygiene" — the minimum every organization should do — and higher
  groups add protection for larger or higher-risk organizations. This directly answers "what do I
  do first?"
- **Actionability.** The safeguards are concrete and checkable, which makes them a great
  on-ramp before tackling the broader management standards.

**When to reach for them.** Use CIS when you want a concrete, ranked to-do list for actually
hardening an environment, rather than a management-system or audit document.

### PCI DSS

The **Payment Card Industry Data Security Standard** (v4.0) applies to any organization that
stores, processes, or transmits **payment card data**. It is maintained by the PCI Security
Standards Council (the major card brands), and compliance is enforced *contractually* by those
brands and acquiring banks — so while it is technically an industry standard, in practice it is
mandatory for anyone who takes card payments. It is organized into requirements (build secure
networks, protect cardholder data, maintain a vulnerability management program, restrict access,
monitor, and so on).

**When to reach for it.** The trigger is simple: *does this business handle credit card data?* If
yes, PCI DSS applies, and the stakes (fines, loss of the ability to take cards) are real.

### SOC 2

**SOC 2** is a reporting framework from the AICPA (the U.S. accountancy body), built on five
**Trust Services Criteria**: Security, Availability, Processing Integrity, Confidentiality, and
Privacy. A SOC 2 engagement produces an independent auditor's **report** describing how well a
service organization's controls meet those criteria. A **Type I** report assesses the design of
controls at a point in time; a **Type II** report assesses whether they operated effectively over
a period (typically 6–12 months).

**When to reach for it.** SOC 2 is the de facto expectation for **SaaS and cloud service
providers** in the U.S. B2B market. When one company evaluates another's software, "send us your
SOC 2 report" is a standard request. It is less a hardening guide and more a way to *earn customer
trust* with third-party assurance.

### Regulations and privacy regimes: GDPR and HIPAA

Regulations differ from the above in that they are **law**, with legal penalties, and they focus on
*outcomes and rights* rather than prescribing a specific control set.

- **GDPR (General Data Protection Regulation):** European Union law governing the personal data of
  people in the EU/EEA. It applies to any organization worldwide that handles such data (so a U.S.
  company with EU customers is in scope). It grants individuals rights over their data (access,
  deletion, portability), requires a lawful basis for processing, mandates breach notification
  (generally within 72 hours), and carries very large fines. It is a *privacy* law that imposes
  security obligations, not a security framework.
- **HIPAA (Health Insurance Portability and Accountability Act):** U.S. law protecting
  **Protected Health Information (PHI)**. Its Security Rule and Privacy Rule require healthcare
  providers, health plans, and their business associates to safeguard patient health data.

**When they apply.** Regulations are triggered by *what data you hold and who/where your people
are*, not by choice. Personal data of EU residents → think GDPR. U.S. patient health data → think
HIPAA. Card data → PCI DSS. Part of your job as a practitioner is recognizing these triggers early,
because they are not optional.

### Putting it together: choosing and adopting a framework

A beginner's practical decision guide:

1. **Let obligations pick themselves first.** Regulations and contractual standards are not a
   choice. Take payments? PCI DSS. Hold EU personal data? GDPR. Sell SaaS to U.S. enterprises?
   You will need SOC 2. Handle U.S. federal CUI? 800-171. List these before anything else.
2. **Pick one "home" framework to organize the program.** For most general organizations, **NIST
   CSF** is the natural backbone because it is free, approachable, and maps to everything else. An
   organization wanting an international certification to show customers often chooses **ISO 27001**.
3. **Use CIS Controls to actually get started.** CSF tells you *which areas* need work; CIS IG1
   gives you a concrete, prioritized to-do list to begin hardening immediately.
4. **Map once, report many.** Implement each control once and use crosswalks to claim it under
   every framework you owe, instead of running parallel projects.
5. **Right-size it.** A ten-person startup should not adopt the full 800-53 catalog. Match the
   rigor (and the CIS Implementation Group) to the organization's size and risk. A framework is a
   tool, not a trophy.
6. **Treat it as a cycle.** Assess current state, set a target profile, close the biggest gaps,
   reassess. Security is continuous; so is working a framework.

## Tools reference

For a conceptual module the "tools" are the authoritative source documents and a few free aids.
All are publicly available at no cost.

| Resource | What it is | One-line use |
|----------|-----------|--------------|
| NIST CSF 2.0 (csf.tools, nist.gov) | The framework itself + reference tool | Look up a Function/Category/Subcategory and its ID |
| NIST OLIR / informative references | Official crosswalks between frameworks | Find which 800-53 control a CSF subcategory maps to |
| CIS Controls v8.1 (cisecurity.org) | 18 prioritized controls + safeguards | Get a concrete, ranked hardening to-do list (start at IG1) |
| CIS crosswalks / mappings | CIS-to-other-framework tables | Reuse one control across CSF, ISO, PCI DSS |
| ISO/IEC 27001:2022 & 27002:2022 | The ISMS standard + control guidance | Reference for certification scope and Annex A controls |
| NIST SP 800-53 Rev.5 | Full control catalog | Look up precise control wording by family (AC, AU, IR…) |
| `python3` (standard library only) | Runs the lab's answer-checker | `python3 check.py answers.txt` |

## Common pitfalls

- **Confusing the four terms.** Calling a single safeguard a "framework" or a law a "standard" will
  confuse everyone. Keep control / framework / standard / regulation straight.
- **Treating compliance as the goal.** Passing the audit is the floor, not the finish line. A green
  checkbox does not mean an attacker cannot get in.
- **Thinking frameworks compete.** They overlap by design. You rarely pick "NIST *or* ISO *or*
  CIS" as rivals; you usually use CSF to organize, CIS to act, and whatever standard/regulation
  your obligations demand — mapped together.
- **Over-adopting.** Dropping the entire 800-53 catalog on a small team guarantees burnout and
  shelfware. Right-size to the organization.
- **Assuming regulations are optional or U.S.-only.** GDPR reaches any company handling EU
  residents' data, wherever that company sits. Obligations follow the data, not your address.
- **Memorizing numbers instead of understanding purpose.** You do not need to recite "AC-2" from
  memory. You need to know *what kind of document* to open and *why*. Look up the specifics.
- **Forgetting Govern and Recover.** Beginners over-index on Protect. A program with no Detect,
  Respond, or Recover is one that prevents what it can and then has no plan for the day prevention
  fails.

## Detection and mitigation

This is a governance module rather than an attack module, so "detection and mitigation" here means
the defensive value of the material itself:

- **Frameworks are a mitigation strategy.** Systematically working a framework like NIST CSF is how
  organizations ensure they have detection (the Detect function: logging, monitoring, alerting) and
  response/recovery capability at all, rather than only prevention.
- **Gap assessment as detection.** Mapping your current controls to a framework and finding the
  empty cells is how you *detect weaknesses in your own program* before an attacker does. The lab
  is a miniature version of exactly this exercise.
- **Evidence and auditability.** Standards push you to log, document, and retain evidence — the same
  artifacts your incident responders and SOC analysts (modules 24–25) will need when something goes
  wrong.

## Key takeaways

- A **control** is one safeguard; a **framework** organizes which areas to cover; a **standard** is
  a published, testable specification (often a catalog of controls); a **regulation** is a law that
  compels an outcome. Learn to tell them apart.
- **NIST CSF 2.0** organizes security into six functions — **Govern, Identify, Protect, Detect,
  Respond, Recover** — and is the best beginner mental model because it is small and maps to
  everything.
- **Know what each major document is for:** 800-53/800-171 (detailed U.S. control catalogs, federal
  and federal-supply-chain), ISO 27001/27002 (international management-system standard you certify
  against), CIS Controls (prioritized, concrete hardening list), PCI DSS (card data), SOC 2
  (third-party assurance for SaaS), GDPR/HIPAA (privacy/health law).
- Frameworks **overlap heavily**; one control satisfies many of them, and **crosswalks** let you
  map once and report many times.
- **Compliance is the floor, not the ceiling.** You can be compliant and insecure; aim for actual
  security and let compliance follow.
- **Choose by obligation first, then organize with CSF, act with CIS, and right-size to the
  organization.**

## Further reading

Public, authoritative sources only:

- NIST, *The NIST Cybersecurity Framework (CSF) 2.0*, NIST CSWP 29 (2024) — nist.gov/cyberframework
- NIST, *SP 800-53 Rev. 5: Security and Privacy Controls for Information Systems and Organizations*
- NIST, *SP 800-171 Rev. 3: Protecting Controlled Unclassified Information in Nonfederal Systems*
- NIST OLIR (National Online Informative References) program — csrc.nist.gov/projects/olir
- ISO/IEC 27001:2022 and ISO/IEC 27002:2022 (ISO catalogue; overviews at iso.org)
- Center for Internet Security, *CIS Critical Security Controls v8.1* — cisecurity.org/controls
- PCI Security Standards Council, *PCI DSS v4.0* — pcisecuritystandards.org
- AICPA, *SOC 2 / Trust Services Criteria* — aicpa-cima.com
- EU, *General Data Protection Regulation (Regulation (EU) 2016/679)* — gdpr.eu / eur-lex.europa.eu
- U.S. HHS, *HIPAA Security Rule and Privacy Rule* — hhs.gov/hipaa
