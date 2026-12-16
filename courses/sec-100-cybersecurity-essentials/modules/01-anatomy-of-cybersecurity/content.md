# Anatomy of Cybersecurity

Course: SEC-100, Module 01

Cybersecurity can look like an endless pile of tools, acronyms and attack names. This
module gives you the skeleton that holds all of it together: a small set of ideas that
every other SEC-100 module hangs from. Once you can name *what* you are protecting, *who*
you are protecting it from, *what* could go wrong, and *how* defenders organise their
work, the rest of the field stops being a jumble and starts being a map.

## Learning objectives

By the end of this module you will be able to:

1. Define the **CIA triad** (confidentiality, integrity, availability) and the extensions
   **authenticity** and **non-repudiation**, and state which one a given incident violates.
2. Use the core vocabulary of risk correctly: **asset, threat, threat actor,
   vulnerability, exploit, risk, and control**, and explain how they relate.
3. Explain **defense-in-depth** and classify a security control by *type*
   (preventive / detective / corrective) and by *category* (administrative / technical /
   physical).
4. Describe the attacker/defender relationship using the **red, blue and purple team**
   model.
5. Walk through the **security lifecycle** (prevent → detect → respond → recover) and place
   a given activity in the right phase.
6. Produce a simple **threat model** that maps assets to threats and to the controls that
   reduce their risk.

## Background

### What "security" is actually protecting

When we say a system is "secure," we are making a claim about three properties of the
information and services it handles. These three properties are the **CIA triad**, the
oldest and most useful mental model in the field.

```
                 +---------------------------+
                 |     The CIA Triad         |
                 +---------------------------+
                 |                           |
   Confidentiality -- only authorised people see the data
       Integrity    -- data is accurate and not tampered with
      Availability   -- the data/service is there when needed
```

- **Confidentiality** — information is disclosed only to people (or systems) that are
  allowed to see it. A medical record shown only to the patient and their doctor has
  confidentiality. A password database dumped onto a public forum has lost it.
- **Integrity** — information is accurate, complete, and changed only in authorised ways.
  Your bank balance has integrity when it reflects your real transactions and nothing
  else. If an attacker silently changes a shipping address on an order, integrity is
  broken even though nothing was "stolen."
- **Availability** — the information or service is accessible when legitimate users need
  it. A website that answers requests has availability. A website knocked offline by a
  flood of traffic (a denial-of-service attack) has lost it, even though the data behind
  it is untouched and unread.

A useful habit: whenever you hear about a breach, ask *which letter of CIA did this
break?* Ransomware that encrypts files breaks **availability** (you cannot reach your
data) and often **confidentiality** (the attacker copied it first). A defaced homepage
breaks **integrity**. A leaked customer list breaks **confidentiality**. Many real
incidents break more than one.

#### Two common extensions: authenticity and non-repudiation

CIA covers most situations, but two more properties matter often enough to name:

- **Authenticity** — you can trust that something is what it claims to be, and that a
  message really came from the sender it names. When your browser shows a valid padlock,
  it is asserting the authenticity of the website's identity. A phishing email that forges
  a colleague's name attacks authenticity.
- **Non-repudiation** — a party cannot credibly deny having performed an action, because
  there is trustworthy evidence (a log, a digital signature) that they did. If every admin
  action is signed and logged, an administrator cannot later claim "that wasn't me."

You will sometimes see these bundled with CIA as the "five pillars" of information
security. For SEC-100, remember CIA as the core and these two as the common add-ons.

### The vocabulary of risk

Security professionals reason about danger with a precise, shared vocabulary. Mixing these
words up is one of the most common beginner mistakes, so learn the distinctions now.

| Term | Plain-English meaning | Example |
|------|----------------------|---------|
| **Asset** | Something of value you want to protect | A customer database, a web server, an employee's laptop, a reputation |
| **Threat** | A potential cause of harm to an asset | Ransomware, a disgruntled insider, a power outage |
| **Threat actor** | The person/group behind a threat | A cybercriminal gang, a nation-state, a careless employee |
| **Vulnerability** | A weakness that a threat could use | An unpatched server, a weak password, an unlocked door |
| **Exploit** | The specific technique/code that takes advantage of a vulnerability | A script that abuses a software bug to run commands |
| **Risk** | The chance of harm *and* how bad it would be | "There is a real chance ransomware encrypts our file server and halts the business" |
| **Control** (or *countermeasure* / *safeguard*) | Something you put in place to reduce risk | Backups, multi-factor authentication, a firewall, security training |

The relationship is best read as a sentence:

> A **threat actor** uses an **exploit** against a **vulnerability** in an **asset**,
> creating **risk**, which we reduce with a **control**.

```
  threat actor ---uses---> exploit ---against---> vulnerability
                                                        |
                                                   (in an asset)
                                                        |
                                                        v
                                                      RISK  <--- reduced by --- control
```

A few sharp distinctions worth memorising:

- A **vulnerability** with no threat able to reach it is low risk. An internet-facing
  vulnerability that attackers are actively exploiting is high risk. *Risk depends on both
  the weakness and whether anyone can use it.*
- A **threat** is not the same as a **threat actor**. "Flooding" is a threat; "the river"
  or "a DoS botnet" is the actor/source.
- An **exploit** is the concrete tool or technique; the **vulnerability** is the hole it
  fits into. No hole, no working exploit.

#### A rough feel for risk

You do not need formal risk math at level 100, but it helps to know the shape of it. Risk
grows with both **likelihood** (how probable is the harm?) and **impact** (how bad would
it be?):

```
  Risk  ≈  Likelihood  ×  Impact
```

A weakness that is easy to exploit and would be catastrophic is the highest priority. A
weakness that is nearly impossible to reach and would barely matter can wait. Most of the
defender's job is spending limited time and money on the risks that score highest — you
will return to this formally in Module 33, *Risk Management in Cybersecurity*.

### Defense-in-depth and layered security

No single control is perfect. Passwords get phished, firewalls get misconfigured, patches
get missed. **Defense-in-depth** is the strategy of stacking independent layers so that
when one fails, another still stands. It is sometimes called the "castle" model: a moat,
then walls, then guards, then a locked keep — an attacker must beat *all* of them.

```
  Attacker
     |
     v
  [ Perimeter firewall ]        <- network layer
     |
     v
  [ Network segmentation ]      <- limits movement if one host falls
     |
     v
  [ Endpoint protection / patching ]  <- host layer
     |
     v
  [ Authentication + MFA ]      <- identity layer
     |
     v
  [ Encryption + access control ]  <- data layer
     |
     v
  [ Backups + monitoring + training ]  <- recovery & people
     |
     v
   The asset
```

Controls are usually classified two ways. You should be able to do both for any control.

**By type — *when* in the timeline the control acts:**

- **Preventive** — stops an incident before it happens (a firewall, MFA, input validation,
  door locks).
- **Detective** — notices an incident in progress or after the fact (log monitoring,
  intrusion detection, CCTV, file-integrity checks).
- **Corrective** — limits the damage and restores normal operation (restoring from backup,
  isolating an infected host, patching the hole that was used).

Some texts add **deterrent** (discourages an actor, e.g. a warning banner) and
**compensating** (a stand-in when the ideal control isn't feasible). Preventive /
detective / corrective is the core set.

**By category — *what kind of thing* the control is:**

- **Administrative** (a.k.a. managerial) — policies, procedures, training, background
  checks. People and process.
- **Technical** (a.k.a. logical) — implemented in hardware or software: firewalls,
  encryption, access-control lists.
- **Physical** — real-world barriers: locks, fences, guards, badge readers.

A strong program uses all categories and all types. Backups (technical + corrective) plus
MFA (technical + preventive) plus security-awareness training (administrative + preventive)
plus log review (technical + detective) cover far more ground together than any one of
them alone.

### Attackers and defenders: red, blue and purple

Security is adversarial — there is someone on the other side. The industry organises that
contest with colour-coded team names:

- **Red team** — plays the attacker. Red teamers emulate real threat actors to find holes
  before the bad guys do. Penetration testers (Module 17) are the best-known example.
- **Blue team** — plays the defender. Blue teamers build, monitor and respond: Security
  Operations Centre (SOC) analysts, incident responders, threat hunters (Modules 24–27).
- **Purple team** — not a separate team so much as a *way of working*: red and blue
  collaborate tightly, so that every attack the red team lands immediately teaches the blue
  team a new detection or defence. "Purple" is red + blue working as one feedback loop.

The important idea for a beginner is that offence and defence are two halves of the same
discipline. SEC-100 deliberately teaches both: you will attack a system in the offensive
modules and defend one in the defensive modules, because understanding each side makes you
better at the other.

### The security lifecycle: prevent, detect, respond, recover

Because no defence is perfect, mature security is a *cycle*, not a one-time setup. A widely
used way to frame it (closely mirrored by the NIST Cybersecurity Framework you will meet in
Module 02) is four ongoing phases:

```
        +-----------+        +-----------+
        |  PREVENT  | -----> |  DETECT   |
        +-----------+        +-----------+
              ^                     |
              |                     v
        +-----------+        +-----------+
        |  RECOVER  | <----- |  RESPOND  |
        +-----------+        +-----------+
              |                     
              +----> lessons learned feed back into PREVENT
```

- **Prevent** — reduce the chance of an incident: patching, hardening, access control,
  training. (Preventive controls.)
- **Detect** — assume some attacks get through, and find them fast: monitoring, alerting,
  threat hunting. (Detective controls.)
- **Respond** — when something is found, contain and eradicate it: isolate hosts, revoke
  credentials, remove malware, communicate. (Corrective controls.)
- **Recover** — restore normal operations and learn: rebuild from backups, confirm the
  threat is gone, and feed what you learned back into *prevent* so the same thing doesn't
  recur.

The feedback arrow is the whole point. A good program gets stronger after every incident
because recovery ends with lessons learned, which improve prevention.

### How the rest of SEC-100 fits this skeleton

Almost every later module is a deep dive into one part of this anatomy:

- **Frameworks and roles (02–03)** — the formal structures and job titles built on these
  concepts.
- **Foundational skills (04–15)** — Linux, Windows, scripting, networking, cloud, crypto:
  the technical ground you need to actually *apply* any of this.
- **Offensive skills (16–22)** — the *red* side: how threat actors find and exploit
  vulnerabilities.
- **Defensive skills (23–29)** — the *blue* side and the lifecycle: SOC work, incident
  response, vulnerability management, defending availability.
- **Specialist and build skills (30–39)** — wireless, embedded/OT, risk management, secure
  development, and your career.

Keep this module's vocabulary handy as you go: when a later module shows you an attack, ask
*which CIA property does it break, and which control stops it?* When it shows you a defence,
ask *what type and category of control is this, and which lifecycle phase does it serve?*

## Technique walkthroughs

This is a conceptual module, so the "techniques" are *analytical moves* you will use for the
rest of your career. Each one is a repeatable way of thinking that you will practise in the
lab.

### Technique 1: Classify an incident by CIA

**What:** Given any security event, decide which of confidentiality, integrity and
availability it violated (often more than one).

**Why it works:** Nearly every attack ultimately harms one of these three properties.
Naming the property tells you what you were supposed to be protecting and points you at the
right control.

**How:** Ask three yes/no questions:

1. Did someone see data they shouldn't? → **Confidentiality.**
2. Was data or a system changed/forged without authorisation? → **Integrity.**
3. Was access to data or a service denied to legitimate users? → **Availability.**

**Worked example:** *An attacker steals a backup tape of customer records.*
- See data they shouldn't? Yes → confidentiality.
- Change anything? No.
- Deny access? No (you still have the live data).
- **Answer: confidentiality.**

*A worm encrypts every file on the file server and demands payment.*
- See data? Possibly, if copied first — but at minimum,
- Deny access? Yes, nobody can open their files → **availability.**
- Change data? Yes, it was encrypted → **integrity** (the files are no longer in their
  correct form).
- **Answer: availability + integrity (and confidentiality if exfiltrated first).**

### Technique 2: Decompose an asset into asset / threat / vulnerability / control

**What:** Take one thing you care about and lay out what threatens it, where it is weak,
and what reduces the risk.

**Why it works:** It forces you to separate the *value* (asset), the *danger* (threat), the
*weakness* (vulnerability) and the *fix* (control) instead of blurring them. Each column
suggests concrete action.

**How:** Draw four columns and fill one row per concern.

**Worked example — asset: the public web server.**

| Asset | Threat (actor) | Vulnerability | Control |
|-------|----------------|---------------|---------|
| Web server | DoS flood (botnet) | Limited bandwidth, no rate limiting | Rate limiting + upstream DDoS protection (preventive, technical) |
| Web server | Web attacker exploiting a bug | Unpatched software | Patch management + WAF (preventive, technical) |
| Web server | Attacker reading the error logs | Verbose errors leak config | Disable debug output (preventive, technical) |

Notice how one asset has several threat/vulnerability/control rows. Real threat models look
exactly like this, just longer.

### Technique 3: Tag a control by type and category

**What:** For any control, state its *type* (preventive / detective / corrective) and its
*category* (administrative / technical / physical).

**Why it works:** It reveals gaps. If every control you own is preventive-technical, you
have no way to *notice* a breach (no detective controls) and no plan to *recover* (no
corrective controls). The two-axis tag makes the gap obvious.

**How:** Ask "when does it act?" (type) and "what kind of thing is it?" (category).

**Worked example:**

| Control | Type | Category |
|---------|------|----------|
| Multi-factor authentication | Preventive | Technical |
| Nightly backups | Corrective | Technical |
| Security-awareness training | Preventive | Administrative |
| SOC log monitoring / alerting | Detective | Technical |
| Badge reader on the server room | Preventive | Physical |
| CCTV recording the data centre | Detective | Physical |
| Incident-response plan | Corrective | Administrative |

Lay these out and you can see at a glance whether you have coverage across the whole grid.

### Technique 4: Build a minimal threat model

**What:** Combine the moves above into a one-page artifact: list your top assets, the main
threats to each, where you are weak, and what control you will add. Rank by rough risk.

**Why it works:** This is the condensed form of what every security team does. It turns a
vague worry ("are we secure?") into a prioritised to-do list.

**How:**
1. List assets, most valuable first.
2. For each, note the top one or two threats and the vulnerability they'd use.
3. Rate likelihood (low/med/high) and impact (low/med/high) → a rough risk.
4. Name a control for the highest-risk rows and tag it by type/category.
5. Sort by risk; that ordering is your plan.

You will produce exactly this artifact in the lab.

## Tools reference

This module needs no attack tooling. The "tools" are the frameworks of thought above, plus
one optional helper to check your lab work.

| Tool | What it is | One-line example |
|------|-----------|------------------|
| CIA triad | Core model of what security protects | "Ransomware broke **availability**." |
| Risk vocabulary | Asset / threat / vulnerability / exploit / risk / control | "The **vulnerability** was an unpatched server; the **control** is patching." |
| Control grid | Type (prev/det/corr) × category (admin/tech/phys) | "MFA = preventive + technical." |
| Prevent-detect-respond-recover | The security lifecycle | "Restoring from backup is the **recover** phase." |
| `python3 lab/check.py` | Stdlib script that checks your lab answers file is *complete* (not that it is correct) | `python3 check.py my-answers.json` |

## Common pitfalls

- **Confusing a threat with a vulnerability.** "We have a malware threat" is not the same
  as "we have an unpatched-software vulnerability." The threat is the danger; the
  vulnerability is the hole it uses. Fixes target vulnerabilities.
- **Confusing a vulnerability with a risk.** A weakness nobody can reach is low risk.
  Always ask *can a threat actor actually get to this?*
- **Treating CIA as "pick one."** Many incidents break two or three properties at once.
  Ransomware is the classic multi-property case.
- **Stacking only one kind of control.** Five preventive-technical controls and nothing
  detective or corrective means you may never notice a breach and can't recover from one.
  Defence-in-depth means *variety*, not just quantity.
- **Thinking security is a one-time project.** It is a lifecycle. "We bought a firewall,
  we're secure" ignores detect, respond and recover.
- **Believing any single control is perfect.** The whole reason for layering is that each
  layer *will* sometimes fail. Design as if it will.
- **Red vs blue as rivals.** The goal is purple: every successful attack should become a
  new defence. They are on the same side.

## Detection and mitigation

For a conceptual module the practical guidance is about *how to apply* the model, not how
to defend a specific technology:

- **Start every security decision from CIA.** Before choosing a control, name which
  property you are protecting. It stops you buying defences for problems you don't have.
- **Keep a living asset inventory.** You cannot protect what you haven't listed. An
  out-of-date inventory is the most common root cause of "we didn't know that server
  existed." Review it on a schedule.
- **Aim for the full control grid.** Deliberately place at least one control in each type
  (preventive, detective, corrective) for your most important assets. The detective and
  corrective columns are the ones beginners forget.
- **Prioritise by risk, not by fear.** Rank with likelihood × impact and fix the top rows
  first. A tidy threat model beats chasing whatever was in the news this week.
- **Close the lifecycle loop.** End every incident — even a drill — with written lessons
  learned that change a preventive control. That feedback is what turns a static defence
  into an improving one.

## Key takeaways

- **CIA** (confidentiality, integrity, availability), extended by **authenticity** and
  **non-repudiation**, defines *what* security protects. For any incident, name the
  property it broke.
- The risk vocabulary — **asset, threat, threat actor, vulnerability, exploit, risk,
  control** — lets you reason precisely. A threat actor uses an exploit against a
  vulnerability in an asset, creating risk, which a control reduces.
- **Risk ≈ likelihood × impact.** Spend effort on the highest-scoring risks.
- **Defense-in-depth** stacks independent layers because no single control is perfect.
  Classify controls by **type** (preventive / detective / corrective) and **category**
  (administrative / technical / physical), and cover the whole grid.
- **Red (attack), blue (defend) and purple (collaborate)** are two halves of one
  discipline; SEC-100 teaches both on purpose.
- Security is a **lifecycle**: prevent → detect → respond → recover, with lessons feeding
  back into prevention. It is never "done."
- Every later SEC-100 module is a zoom-in on some part of this anatomy.

## Further reading

Public references only:

- NIST, *An Introduction to Information Security*, Special Publication 800-12 Rev. 1 —
  CIA triad and foundational concepts. <https://doi.org/10.6028/NIST.SP.800-12r1>
- NIST, *Framework for Improving Critical Infrastructure Cybersecurity* (Cybersecurity
  Framework) — the Identify/Protect/Detect/Respond/Recover functions that mirror the
  lifecycle in this module. <https://www.nist.gov/cyberframework>
- NIST, *Glossary of Key Information Security Terms* (NISTIR 7298) — authoritative
  definitions of asset, threat, vulnerability, risk and control.
  <https://csrc.nist.gov/glossary>
- ENISA, *Threat Landscape* reports — real-world examples of threats and threat actors.
  <https://www.enisa.europa.eu/topics/cyber-threats>
- MITRE ATT&CK — a public catalogue of real adversary techniques, useful to see what
  "threats" concretely look like. <https://attack.mitre.org/>
- OWASP, *Threat Modeling* — a beginner-friendly guide to the modelling you practise in the
  lab. <https://owasp.org/www-community/Threat_Modeling>
