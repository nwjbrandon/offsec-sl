# Answers: Cybersecurity Frameworks and Standards

Course: SEC-100, Module 02

Worked solutions for the NimbusClinic lab. Each item gives the answer and the reasoning. If you are
still attempting the lab, stop here and finish `lab/answers.txt` first — these are the solutions.

The grader (`lab/check.py`) stores only salted hashes, so it can tell you *that* an answer is right
without telling you *what* it is. This file is the plaintext key; keep it out of the `lab/`
directory.

---

## Exercise 1 — Name the thing

| Key | Item | Answer | Why |
|-----|------|:------:|-----|
| 1a | "Require MFA on all admin accounts" | **C** | A single, specific safeguard you implement — one brick. |
| 1b | NIST Cybersecurity Framework | **F** | A high-level model for organizing a whole program; voluntary, not a checklist. |
| 1c | ISO/IEC 27001 | **S** | A published specification you can be certified against. |
| 1d | GDPR | **R** | A law with legal penalties, imposed by government. |
| 1e | "Encrypt all laptop hard drives" | **C** | Again one concrete safeguard. |
| 1f | HIPAA | **R** | U.S. law protecting health data. |
| 1g | NIST SP 800-53 | **S** | A formally published control catalog / specification. |
| 1h | "Daily review of server logs" | **C** | A single operational safeguard. |

Key idea: controls are the individual bricks; a framework is the blueprint of which rooms you need;
a standard is a published, testable specification (often a catalog of controls); a regulation is a
law that compels an outcome. The two laws (GDPR, HIPAA) are regulations; the two published specs
(ISO 27001, SP 800-53) are standards; the model (CSF) is a framework; the three "do this specific
thing" items are controls.

## Exercise 2 — Gaps to NIST CSF functions

| Gap | Summary | Function | Reasoning |
|-----|---------|:--------:|-----------|
| G1 | No asset inventory | **ID** (Identify) | You cannot protect what you do not know you have; knowing your assets is the Identify function. |
| G2 | No MFA on production | **PR** (Protect) | Access control and authentication are safeguards — the Protect function. |
| G3 | Logs never reviewed, no alerting | **DE** (Detect) | Monitoring/logging/alerting to notice an attack is the Detect function. |
| G4 | No incident response plan | **RS** (Respond) | Planning how to contain and handle an incident is the Respond function. |
| G5 | Untested backups, no recovery procedure | **RC** (Recover) | Restoring operations and backups is the Recover function. |
| G6 | No accountable owner, no policy/risk process | **GV** (Govern) | Accountability, policy, and risk strategy are exactly what CSF 2.0 added the Govern function for. |
| G7 | No security awareness training | **PR** (Protect) | Awareness and training is a protective safeguard (Protect). |
| G8 | Laptops unencrypted | **PR** (Protect) | Data-at-rest encryption is a protective safeguard (Protect). |

Note how the gaps deliberately span all six functions. A common beginner mistake is to file
everything under Protect; G6 (Govern) and G5 (Recover) catch that.

## Exercise 3 — Gaps to CIS Controls (v8)

| Gap | CIS Control | Name |
|-----|:-----------:|------|
| G1 | **1** | Inventory and Control of Enterprise Assets |
| G2 | **6** | Access Control Management (includes MFA) |
| G3 | **8** | Audit Log Management |
| G4 | **17** | Incident Response Management |
| G5 | **11** | Data Recovery |
| G6 | **0** | No single CIS Control fits cleanly — governance/accountability is a leadership and management concern (and sits in CSF's Govern function). The CIS Controls are a technical/operational control set and assume someone already owns the program. |
| G7 | **14** | Security Awareness and Skills Training |
| G8 | **3** | Data Protection (includes encryption of data at rest) |

G6 is the teaching point: not every problem maps to a technical control. Some gaps are about *who
decides and who is accountable*, which frameworks like NIST CSF (Govern) and management standards
like ISO 27001 address, but a hardening checklist like CIS does not.

## Exercise 4 — Which framework / standard / regulation applies

| Situation | Answer | Trigger |
|-----------|:------:|---------|
| S1 — stores U.S. patient medical data | **HIPAA** | U.S. Protected Health Information → HIPAA. |
| S2 — processes EU residents' personal data | **GDPR** | Personal data of people in the EU → GDPR applies even to a U.S. company. |
| S3 — takes credit card payments | **PCI DSS** | Handling cardholder data → PCI DSS. |
| S4 — customer wants an independent report proving controls worked over the past year | **SOC 2** (Type II) | Third-party assurance over a period of time for a SaaS provider → SOC 2 Type II. |
| S5 — wants an international certification of its ISMS | **ISO/IEC 27001** | Certifiable, internationally recognized management-system standard. |
| S6 — wants a free, high-level way to organize the program and brief the board | **NIST CSF** | Free, voluntary, executive-friendly framework for organizing and communicating a program. |

The lesson: obligations (S1–S3, and arguably S4) choose themselves based on the data you hold and
who you sell to. S5 and S6 are choices the organization makes to organize and to prove its program.

The difference between S4 and S5 is worth dwelling on: **SOC 2** produces an auditor's *report* a
customer reads (common U.S. SaaS expectation, and S4 asks specifically for effectiveness over the
past year, i.e. a **Type II**), while **ISO 27001** produces a *certificate* against an
international standard (often expected by non-U.S. customers).

## Exercise 5 — Compliance is not security

| Situation | Answer | Reasoning |
|-----------|:------:|-----------|
| Sc1 | **A** (compliant but insecure) | It passed the PCI audit (compliant) yet was breached through an unpatched server and stale antivirus (insecure). Passing the checklist did not stop the attack. |
| Sc2 | **B** (secure but not compliant) | Genuinely good engineering and MFA (secure), but no policies and no report, so it cannot *prove* it and fails the assessment (not compliant). |
| Sc3 | **C** (both) | Tested IR plan, daily log review, encryption, and a current assessment — the controls are real *and* demonstrable. |

Compliance is the floor, not the ceiling. Sc1 is the classic "checkbox security" failure; Sc2 shows
that good security without evidence still loses deals; Sc3 is the goal — real controls plus the
evidence to prove them.

## Exercise 6 — Capstone

- **6a — IG1.** NimbusClinic is small (~40 people). CIS Implementation Group 1 is "essential cyber
  hygiene," the baseline every organization should achieve first. Starting with IG2/IG3 would
  overwhelm a small team. Right-size the rigor to the organization.
- **6b — NIST CSF.** It is free, high-level, maps to everything else, and its six functions give a
  board-friendly way to say "here is where we are strong and where we are weak." It is the natural
  "home" framework to organize the whole program.
- **6c — G1 (asset inventory).** It maps to **CIS Control 1**, which is numbered first on purpose:
  you cannot protect, monitor, patch, or recover assets you do not know you have. Fixing the
  inventory gap first makes every other control more effective. (In CSF terms, this is the Identify
  function underpinning everything else.)

**Sample recommendation (your wording will differ):**

> NimbusClinic's non-negotiable obligations are set by its data and customers: HIPAA (patient health
> data), GDPR (EU patients), PCI DSS (card copays), and a SOC 2 Type II report to close enterprise
> sales; ISO 27001 certification is worth pursuing for European clinic trust. Use **NIST CSF 2.0**
> as the home framework to organize the program and brief the board, and use the **CIS Controls at
> Implementation Group 1** as the concrete starting to-do list. Begin with **asset inventory
> (CIS Control 1 / Identify)**, because every other safeguard depends on knowing what exists, then
> close the Protect gaps (MFA, encryption, training), and stand up Detect, Respond, and Recover
> capability (log review, an incident-response plan, tested backups). Implement each control once
> and reuse it across frameworks via crosswalks rather than running parallel projects.

---

## Self-check quiz

1. What is the difference between a *control* and a *standard*?
2. Name the six functions of NIST CSF 2.0 in order, and say which one was added in the 2.0 (2024)
   release.
3. An organization passes its annual audit but is breached the next week through a misconfiguration
   the checklist never covered. In one sentence, what does this illustrate?
4. A U.S. software company has customers in France. Which regulation does that fact pull it into,
   and does being U.S.-based exempt it?
5. Your startup wants a concrete, *prioritized* list of what to harden first. Which resource is the
   best fit, and what feature of it answers "what first?"
6. A prospective enterprise customer says "send us your SOC 2 report." What kind of document is
   that, and what does a *Type II* report add over a *Type I*?
7. Why do crosswalks/mappings between frameworks exist, and what practical benefit do they give an
   organization?
8. Which NIST document is the large federal control catalog, and which trimmed-down version applies
   to private companies handling U.S. government data?
9. True or false: adopting more frameworks always makes an organization more secure. Explain.
10. A gap reads "leadership has never decided who is accountable for security." Which CSF function
    is this, and why does no single CIS Control map to it cleanly?

### Answers

1. A **control** is one specific safeguard you implement (e.g. "enforce MFA"); a **standard** is a
   published, testable specification — often a whole catalog of controls — that you can be measured
   or certified against (e.g. ISO 27001, SP 800-53).
2. **Govern, Identify, Protect, Detect, Respond, Recover.** **Govern** was added in CSF 2.0 (2024)
   and wraps around the other five.
3. Compliance is not the same as security — you can be compliant (pass the audit) and still be
   insecure. Compliance is the floor, not the ceiling.
4. **GDPR**, because it processes the personal data of people in the EU. Being U.S.-based does not
   exempt it; GDPR follows the data subjects, not the company's location.
5. The **CIS Critical Security Controls**. Its **Implementation Groups (IG1/IG2/IG3)** — start at
   IG1 — build prioritization in, answering "what first?".
6. A **SOC 2** report is an independent auditor's report on how well a service organization meets
   the Trust Services Criteria. **Type I** assesses the *design* of controls at a point in time;
   **Type II** assesses whether they *operated effectively over a period* (typically 6–12 months).
7. Because all frameworks describe the same good security, the same control satisfies many of them.
   Crosswalks let an organization **implement a control once and claim credit for it across every
   framework it must satisfy**, instead of running parallel projects.
8. **SP 800-53** is the large federal catalog; **SP 800-171** is the trimmed subset for private
   (nonfederal) companies handling Controlled Unclassified Information.
9. **False.** Frameworks overlap; adding more does not add security by itself and can overwhelm a
   small team (shelfware). Security comes from *implementing and operating* the right controls, not
   from the number of frameworks adopted.
10. The **Govern (GV)** function. No single CIS Control maps cleanly because governance is a
    leadership/accountability and risk-management concern; the CIS Controls are an
    operational/technical control set that assumes someone already owns the program.
