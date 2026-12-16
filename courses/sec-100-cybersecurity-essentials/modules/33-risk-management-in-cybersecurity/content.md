# Risk Management in Cybersecurity

Course: SEC-100 (Cybersecurity Essentials) · Module 33 · Level 100 (OSCC-SEC)
Previous: Industrial Control Systems and OT · Next: Introduction to Building Skills for Cybersecurity

Every earlier module in this course gave you a piece of the picture: how attackers break in (16-22),
how defenders watch and respond (23-29), and how whole classes of systems — wireless, embedded,
industrial — fail (30-32). This module steps back and asks the question a business actually cares about:
**given limited money and time, what should we fix first, and what are we willing to live with?**

That question is the job of **risk management**. It is the discipline that turns a pile of technical
findings into business decisions. A vulnerability scan (module 26) tells you a server is missing a
patch; risk management tells you whether that unpatched server — holding what data, reachable from where,
worth how much — deserves this quarter's budget ahead of everything else. Security teams never have
enough resources to eliminate every weakness, so they must **prioritise**, and risk is the common
currency that lets you compare a phishing problem, a ransomware exposure and an ageing firewall on the
same scale.

This is a level-100 module: we build every concept from first principles and define every term. You will
finish able to speak the vocabulary (asset, threat, vulnerability, likelihood, impact, risk), run a small
**qualitative** assessment with a risk matrix, run a **quantitative** one with the SLE/ARO/ALE formulas,
choose and justify a **treatment** for each risk, maintain a **risk register**, and explain where this
sits in the wider world of **governance, risk and compliance (GRC)** and frameworks like the NIST RMF,
ISO 27005 and FAIR. The lab is a complete, **offline** risk assessment for a fictional clinic — no
infrastructure, just judgment and arithmetic you can check.

Scope note: module 02 covered security *frameworks and standards* (what NIST CSF and ISO 27001 *are*);
module 26 covered *vulnerability management* (the lifecycle of individual software flaws). This module is
the **risk-management discipline itself** — the governance process that consumes the output of vuln
management and maps onto those frameworks. We touch the frameworks only where risk plugs into them.

## Learning objectives

By the end of this module you should be able to:

1. **Define** the core terms — asset, threat, threat actor, vulnerability, likelihood, impact — and state
   the central relationship **risk = f(likelihood, impact)**.
2. Walk the **risk-management lifecycle** — identify → assess → treat → monitor — and explain why it is a
   continuous loop, not a one-off project.
3. Run a **qualitative** assessment: score likelihood and impact on a scale, read a **risk matrix / heat
   map**, and produce a risk rating.
4. Run a **quantitative** assessment: compute **SLE**, **ARO** and **ALE** from asset value and exposure,
   and use **ALE** to justify the cost of a control.
5. Choose an appropriate **risk treatment** — mitigate, transfer, avoid, accept — for a given risk and
   explain **residual risk**, **risk appetite** and **risk tolerance**.
6. Maintain a **risk register**, situate the whole activity inside **GRC** and the common frameworks
   (NIST RMF/CSF, ISO 27005, FAIR — at awareness level), account for **third-party / supply-chain**
   risk, and **communicate risk to leadership** in terms they will act on.

## Background

### The five words everything is built from

Risk management has a small, precise vocabulary. Confuse these words and every later step goes wrong, so
define them once and use them exactly:

| Term | Plain definition | Clinic example |
|------|------------------|----------------|
| **Asset** | Something of value you are trying to protect — data, a system, a service, a reputation. | The electronic health record (EHR) database. |
| **Threat** | A potential cause of harm to an asset — a *what could go wrong*. | Ransomware; a lost laptop; a flood. |
| **Threat actor / threat source** | *Who or what* brings the threat: a criminal group, an insider, a careless user, nature. | A ransomware crew; a clumsy staff member. |
| **Vulnerability** | A **weakness** that a threat can use — a missing patch, no encryption, no backup test. | Backups are never tested; laptops have no disk encryption. |
| **Likelihood** | How probable it is that the threat exploits the vulnerability in a given period (often a year). | "Likely — healthcare is targeted and our controls are weak." |
| **Impact (consequence)** | How bad it is if it happens — money, downtime, data exposed, safety, reputation. | "Catastrophic — patient care stops and records leak." |

A **risk** is the combination of a specific threat exploiting a specific vulnerability against a specific
asset, with an estimated likelihood and impact. "Ransomware" is not a risk; "**ransomware encrypts the
EHR database because backups are untested, likely, with catastrophic impact**" is a risk. Write risks as
full sentences — threat + vulnerability + asset + consequence — and the rest of the process gets easy.

### Risk = f(likelihood, impact)

The single most important idea in the module:

```
Risk = f(Likelihood, Impact)
```

Risk is a **function of how probable** an event is **and how much it would hurt**. Neither factor alone is
enough. A meteor hitting your data centre is catastrophic but so unlikely you would be mad to spend on it;
a daily spam email is near-certain but trivial. The risks that matter are the ones that are *both*
reasonably likely *and* seriously harmful. Every method below — qualitative matrices and quantitative
dollar figures alike — is just a different way of estimating those two numbers and combining them.

Note the `f()`, not a hard `×`. Qualitative methods multiply small integer scores; quantitative methods
multiply money by a frequency. Both are *models* — deliberate simplifications. They are useful for
**ranking and comparing** risks, not for predicting the future to the penny.

### The risk-management lifecycle

Risk management is a **continuous loop**, because assets, threats and controls all change. A common way to
draw it:

```
        ┌─────────────────────────────────────────────────────┐
        │                                                     │
        ▼                                                     │
   ┌─────────┐     ┌─────────┐     ┌─────────┐     ┌─────────┐ │
   │IDENTIFY │ ──▶ │ ASSESS  │ ──▶ │  TREAT  │ ──▶ │ MONITOR │─┘
   │assets,  │     │likelihood│     │mitigate/│     │ review, │
   │threats, │     │× impact =│     │transfer/│     │ re-score│
   │vulns    │     │ risk     │     │avoid/   │     │ on change│
   │         │     │ rating   │     │accept   │     │         │
   └─────────┘     └─────────┘     └─────────┘     └─────────┘
```

- **Identify** — build an inventory of assets, work out the threats to each, and the vulnerabilities that
  let those threats land. (Your asset inventory and vuln scans from module 26 feed this.)
- **Assess** — estimate likelihood and impact for each risk and combine them into a rating. Qualitative,
  quantitative, or both.
- **Treat** — decide what to do about each risk: reduce it, shift it, drop the activity, or accept it.
- **Monitor** — track treated risks, watch for changes (new asset, new CVE, control that stopped working),
  and feed anything new back to *identify*. Re-assess on a schedule and on trigger events.

Some frameworks add explicit **establish context** (set scope and appetite) at the front and
**communicate & consult** / **record & report** running alongside every step — ISO 31000 draws it that
way. The four verbs above are the core engine.

### Two ways to assess: qualitative vs quantitative

Once you have a risk, you need to *size* it. There are two families of method, and mature programs use
both.

**Qualitative** assessment rates likelihood and impact on an ordinal scale — typically 1-5 or
Low/Medium/High — and reads the result off a **risk matrix** (also called a **heat map**). It is fast,
needs no hard data, and is how most risks get triaged. Its weakness is that the numbers are *labels*, not
quantities: "High × High" tells you to pay attention but not whether to spend \$10k or \$1M.

A 5×5 matrix looks like this. The cell value is `Likelihood × Impact`; the band is the rating:

```
                      I M P A C T  →
            1(Neg)  2(Minor) 3(Mod)  4(Major) 5(Catas)
         ┌───────┬───────┬───────┬───────┬───────┐
   5 (AC)│   5 M │  10 M │  15 H │  20 C │  25 C │
         ├───────┼───────┼───────┼───────┼───────┤
   4 (L) │   4 L │   8 M │  12 H │  16 C │  20 C │
L        ├───────┼───────┼───────┼───────┼───────┤
I  3 (P) │   3 L │   6 M │   9 M │  12 H │  15 H │
K        ├───────┼───────┼───────┼───────┼───────┤
E  2 (U) │   2 L │   4 L │   6 M │   8 M │  10 M │
         ├───────┼───────┼───────┼───────┼───────┤
   1 (R) │   1 L │   2 L │   3 L │   4 L │   5 M │
         └───────┴───────┴───────┴───────┴───────┘

Bands (score = L × I):   Low 1-5   ·   Medium 6-10   ·   High 11-15   ·   Critical 16-25
```

(AC = almost certain, L = likely, P = possible, U = unlikely, R = rare.) The exact bands are a choice the
organisation makes and writes down; what matters is that everyone uses the *same* matrix so ratings are
comparable. In colour, the top-right is red, the bottom-left green — hence "heat map".

**Quantitative** assessment puts **money** on risk. It is harder (you need asset values and frequency
estimates) but it speaks the language of budgets and lets you compare the cost of a loss with the cost of
a control. The classic formulas:

```
SLE  = Asset Value (AV)  ×  Exposure Factor (EF)        single-loss expectancy  (one event, in $)
ARO                                                      annualised rate of occurrence (events / year)
ALE  = SLE  ×  ARO                                       annualised loss expectancy  ($ / year)
```

- **AV** — what the asset is worth (replacement + data + downtime value).
- **EF** — the fraction of the asset's value destroyed by *one* occurrence, 0-1 (0.5 = half).
- **SLE** — expected loss from **one** event: `AV × EF`.
- **ARO** — how many times per year you expect it: `2` = twice a year, `0.5` = once every two years,
  `0.1` = once a decade.
- **ALE** — the expected **yearly** cost of this risk: `SLE × ARO`. This is the headline number.

#### Worked ALE example

A clinic laptop holds data worth, all-in, **\$80,000** (the device, plus breach-notification and recovery
costs if it is lost unencrypted). Experience says a laptop is lost or stolen about **twice a year**
(ARO = 2), and a single loss exposes about **75%** of that value (EF = 0.75).

```
SLE = AV × EF   = $80,000 × 0.75  = $60,000   (cost of one lost laptop)
ALE = SLE × ARO = $60,000  × 2    = $120,000  (expected cost per year)
```

So this risk costs the business roughly **\$120,000 a year**. Now the payoff: suppose full-disk
encryption costs **\$15,000 a year** and would make a lost laptop a non-event (the data is unreadable, so
EF drops to near 0, taking the ALE to near \$0). The control removes ~\$120,000 of annual loss for
\$15,000 of annual cost. That comparison — **ALE before − ALE after − cost of control = benefit** — is
the heart of a security business case. A control that costs more than the risk it removes is a bad buy,
and ALE is how you prove it either way.

> Honesty check: the inputs (AV, EF, ARO) are *estimates*, often rough ones. Quantitative risk looks
> precise because it has dollar signs, but \$120,000 really means "roughly six figures a year." Use it to
> **compare options and size decisions**, not as a guarantee. Models like **FAIR** (below) exist to make
> these estimates more defensible by using ranges and probability distributions instead of single guesses.

### Risk treatment: the four options

Once a risk is sized, you decide what to do. There are exactly **four** treatment options — every action
is one of these:

| Option | What it means | Example |
|--------|---------------|---------|
| **Mitigate** (reduce) | Apply a control to lower likelihood and/or impact. The most common choice. | Encrypt laptops; patch the portal; add MFA; test backups. |
| **Transfer** (share) | Shift the financial consequence to someone else. Does **not** remove the risk. | Buy **cyber-insurance**; put liability on a vendor by contract. |
| **Avoid** (eliminate) | Stop doing the risky thing, or retire the asset, so the risk cannot occur. | Decommission an unpatchable end-of-life server; don't collect data you don't need. |
| **Accept** (retain) | Knowingly take the risk — no new control — because it is within appetite or a control costs more than it saves. | Accept the minor risk of a low-value kiosk, and document the decision. |

Two things people get wrong. First, **transfer is not elimination**: insurance pays *some* of the money
back, but you still suffer the breach, the downtime and the reputational harm — and the insurer may refuse
to pay if your controls were inadequate. Second, **accept must be a deliberate, documented, signed-off
decision** by someone with the authority to own the consequence — not the silent result of ignoring a
risk. "We didn't get to it" is not acceptance; it is negligence.

### Residual risk

No treatment makes a risk zero. The risk **left over after** you apply a control is the **residual risk**:

```
Inherent risk  ──(apply control / mitigate)──▶  Residual risk  ──(accept)──▶  owned by the business
```

- **Inherent risk** — the risk *before* any treatment (the raw, unprotected exposure).
- **Residual risk** — what remains *after* treatment. You encrypt the laptops; the residual risk of a
  sophisticated attack on a powered-on, logged-in device still exists, just much smaller.

The crucial rule: **someone must explicitly accept the residual risk.** Mitigation reduces a risk until
the residual is small enough to fall inside **risk appetite** — and then the business formally accepts
what is left. Security is **risk reduction to an acceptable level, never risk elimination.**

### Risk appetite and risk tolerance

You cannot decide "is this acceptable?" without first stating **how much risk the organisation is willing
to take**. Two related terms:

- **Risk appetite** — the broad, strategic amount and type of risk an organisation is *willing to pursue
  or accept* in pursuit of its objectives. ("We will not accept any risk to patient safety; we accept
  moderate financial risk to move fast on new services.") Set by leadership/the board.
- **Risk tolerance** — the specific, often quantified, acceptable variation around that appetite for a
  given risk or area. ("No single internet-facing system may carry a residual risk above *High*"; "ALE
  over \$100k must go to the risk committee.")

Appetite is the policy; tolerance is the measurable threshold you check each risk against. Together they
turn "is this okay?" from an argument into a lookup: if the residual rating is within tolerance, accept
and move on; if not, treat further or escalate.

### The risk register

The **risk register** is the living record of the whole process — one row per risk, maintained over time.
It is the single most useful artefact a risk program produces. A typical register has columns like:

| Field | Purpose |
|-------|---------|
| Risk ID | Stable handle (R-01). |
| Risk statement | Threat + vulnerability + asset + consequence, in a sentence. |
| Asset / owner | What is at stake and **who is accountable** for the risk. |
| Likelihood / Impact | The assessed scores (and/or ALE). |
| Rating / score | The combined result and band. |
| Existing controls | What already reduces it. |
| Treatment | Mitigate / transfer / avoid / accept, with the plan and due date. |
| Residual rating | The risk after treatment. |
| Status / review date | Open, treated, accepted; when to look again. |

A register makes risk **auditable** (you can show *why* you chose to fix X before Y), **accountable**
(every risk has an owner), and **trackable** (you can see risk going down as controls land). Auditors,
regulators and your future self will all ask for it.

### GRC and the frameworks

Risk management does not happen in a vacuum. It is the "R" in **GRC — Governance, Risk and Compliance** —
the umbrella for how an organisation directs and controls itself:

- **Governance** — who sets direction, policy and accountability (the board, a risk committee, CISO).
- **Risk** — the process in this module: identify, assess, treat, monitor.
- **Compliance** — meeting external obligations: laws (e.g. HIPAA for a clinic, GDPR), contracts, and
  standards (PCI DSS). Compliance tells you some risks you *must* treat regardless of your own appetite.

Risk is the engine that connects the three: governance sets the appetite, risk work prioritises the
spend, and compliance sets non-negotiable minimums. The common frameworks give you a **structured
method** so you are not inventing one — you should recognise these (module 02 introduced the first two):

- **NIST Cybersecurity Framework (CSF 2.0)** — organises security into functions **Govern, Identify,
  Protect, Detect, Respond, Recover**. Risk management lives mostly in *Govern* and *Identify*.
- **NIST Risk Management Framework (RMF, SP 800-37)** — a formal 7-step process (Prepare, Categorize,
  Select, Implement, Assess, Authorize, Monitor) used heavily in US government systems. Note the explicit
  **Authorize** step — a named official formally accepts the residual risk before a system goes live.
- **ISO/IEC 27005** — the risk-management guidance that supports an **ISO 27001** information-security
  management system; **ISO 31000** is the generic, organisation-wide risk standard it aligns with.
- **FAIR (Factor Analysis of Information Risk)** — a **quantitative** model that decomposes risk into
  frequency and magnitude factors and expresses it as a **range of dollar losses with probabilities**,
  not a single number. It is the rigorous answer to "your ALE is just one guess."

For a level-100 course you need to **recognise what each is for**, not operate them. The through-line:
they all implement the same identify → assess → treat → monitor loop, just with different rigour and
vocabulary.

### Third-party and supply-chain risk

Your risk is not confined to systems you own. Every vendor, SaaS provider, contractor and open-source
dependency you rely on can be the path an attacker uses — the clinic's billing system, its cloud EHR
host, the software library inside its portal. This is **third-party / supply-chain risk**, and it has
caused some of the largest breaches on record (a trusted supplier is compromised, and the attack flows
downstream to everyone who trusts it).

The same lifecycle applies, with extra steps you cannot perform yourself:

- **Inventory** your third parties and what data/access each has (you cannot manage what you have not
  listed).
- **Assess** them before and during the relationship — security questionnaires, evidence of controls, and
  independent attestations such as a **SOC 2 report** or an **ISO 27001 certificate**.
- **Contract** for security — require controls, breach-notification timelines and a **right to audit**;
  use contracts to *transfer* some risk.
- **Monitor** continuously; a vendor that was secure at onboarding may not stay that way.

The hard truth: you can **outsource the work but not the accountability.** If a vendor leaks your patient
data, your patients — and your regulator — hold *you* responsible.

### Communicating risk to leadership

A risk assessment that stays in the security team changes nothing. The point of all this is to drive a
decision by someone who controls budget and accepts consequences, so **how you communicate risk is part
of the job**:

- **Talk business, not CVEs.** Leadership does not act on "CVE-2024-1234, CVSS 9.8." They act on "a
  likely ransomware event could stop patient care for a week and cost ~\$360k; \$40k of controls removes
  most of it." Translate technical findings into **likelihood, money, downtime, safety and reputation.**
- **Prioritise ruthlessly.** Give them the **top few** risks, not a 200-row register. A heat map and a
  one-page summary beat a spreadsheet dump.
- **Recommend, with options and cost.** For each top risk, state the recommended treatment, what it costs,
  and the residual risk if they do it (and if they don't). You advise; **they decide and own the
  decision.**
- **Be honest about uncertainty.** Say when a number is a rough estimate. Credibility, once lost to a
  scary guess that didn't happen, is hard to win back.
- **Make acceptance explicit.** When leadership chooses to accept a risk, record it in the register with
  their name against it. That protects the organisation *and* you.

## Technique walkthroughs

### Technique 1 — Score a risk qualitatively and read the matrix

**What:** turn facts about a risk into a Likelihood score (1-5), an Impact score (1-5) and a rating.

**Why it works:** a shared rubric makes subjective judgments comparable. Two analysts given the same facts
and rubric should land within a point of each other, and the matrix converts the pair into one rating
everyone reads the same way.

**How:** map the facts to the rubric, multiply, read the band.

```
Risk R-01: "Ransomware encrypts the EHR database because backups are untested."
  Facts: healthcare is actively targeted and our controls are weak  -> Likelihood = 4 (Likely)
         patient care stops and PHI is exposed; est. > $500k        -> Impact     = 5 (Catastrophic)
  Score  = L × I = 4 × 5 = 20
  Band   = 16-25  -> CRITICAL
```

Likelihood rubric (per year): 1 Rare (<1-in-10-years) · 2 Unlikely (every 3-10y) · 3 Possible (every
1-3y) · 4 Likely (one+ a year) · 5 Almost certain (monthly+). Impact rubric: 1 Negligible (<\$5k) · 2
Minor (\$5-25k) · 3 Moderate (\$25-100k) · 4 Major (\$100-500k) · 5 Catastrophic (>\$500k **or** patient
safety / mass data breach). Write the rubric down **once** and apply it to every risk — consistency is the
whole point.

### Technique 2 — Size a risk quantitatively with ALE

**What:** express a risk as an annual dollar figure.

**Why it works:** budgets are in dollars. ALE lets you rank risks by money and compare a loss against the
cost of avoiding it.

**How:** gather AV, EF and ARO; apply the formulas.

```
Risk Q-01: ransomware on the EHR estate.
  AV  = $1,200,000     (systems + data + a week of lost operations)
  EF  = 0.60           (a hit takes out ~60% of that value before recovery)
  ARO = 0.5            (expected about once every two years)

  SLE = AV × EF   = 1,200,000 × 0.60 = $720,000     (one event)
  ALE = SLE × ARO = 720,000  × 0.50  = $360,000     (per year)
```

Then do the control business case: a \$40k/year programme of **tested offline backups + EDR + network
segmentation** might cut the ARO and EF enough to drop the ALE to, say, \$90k. Benefit =
\$360k − \$90k − \$40k = **\$230k/year of avoided loss.** That sentence is what gets a control funded.

### Technique 3 — Choose a treatment and state the residual

**What:** pick mitigate / transfer / avoid / accept for a risk, and name what remains.

**Why it works:** forcing every risk into exactly one of four buckets makes the decision explicit and the
register complete. The residual statement stops "mitigated" from being mistaken for "gone."

**How:** match the risk's shape to the option.

- High rating, cheap effective control available → **mitigate** (laptops → full-disk encryption).
- Can't remove the activity, but the financial tail is large and someone will insure it → **transfer**
  (buy cyber-insurance for breach-liability costs) — *in addition to*, not instead of, basic controls.
- The asset has little value and cannot be made safe (end-of-life, vendor gone) → **avoid**
  (decommission/replace it).
- Low rating, inside tolerance, or control costs more than the risk → **accept** (document and sign off).

Always finish with: *"After treatment, residual risk = [rating/\$], accepted by [owner] on [date]."*

### Technique 4 — Build and maintain the risk register

**What:** record every risk as a row and keep it alive.

**Why it works:** it is the audit trail, the to-do list and the communication source in one place. The
act of writing the risk statement forces clarity; the owner column forces accountability.

**How:** for each risk, fill ID, statement, asset, owner, L, I, score, rating, existing controls,
treatment + plan + due date, residual rating, review date. Sort by rating (or ALE) to get your priority
order. Re-score on a schedule (e.g. quarterly for the top risks) and whenever something changes — a new
system, a new vulnerability, a control that failed, an incident. The register is never "done."

## Tools reference

Risk management is mostly a thinking discipline; its "tools" are techniques and artefacts, plus software
that keeps them tidy. At this level, know the concepts — the lab uses a spreadsheet/JSON and a tiny
Python calculator, which is all a small organisation really needs.

| Tool / artefact | What it is | One-line example |
|-----------------|-----------|------------------|
| **Risk matrix / heat map** | A grid mapping Likelihood × Impact to a rating band. | 5×5 grid; "4 × 5 = 20 → Critical." |
| **Risk register** | The living per-risk record (spreadsheet or GRC tool). | One row: R-01, owner, score 20, treatment "mitigate". |
| **SLE/ARO/ALE calculator** | The three quantitative formulas, on paper or in code. | `ALE = (AV × EF) × ARO`. |
| **Likelihood/Impact rubric** | Written definitions for each 1-5 score. | "Impact 5 = >\$500k or patient safety." |
| **Risk appetite/tolerance statement** | Leadership's written limits. | "No internet-facing residual risk above High." |
| **GRC platform** (awareness) | Software to store registers, map controls to frameworks, track treatment. | e.g. an enterprise GRC suite — overkill for a clinic. |
| **FAIR model** (awareness) | Quantitative risk via loss-frequency × loss-magnitude ranges. | Expresses risk as "\$200k-\$900k, 80% confidence." |

## Common pitfalls

- **Treating a threat as a risk.** "Phishing" is a threat; a risk names the vulnerability, asset and
  consequence too. Vague risks cannot be scored or owned.
- **Confusing likelihood with impact.** A rare-but-catastrophic risk and a frequent-but-trivial one can
  share a score; the *treatment* is totally different. Always keep the two numbers separate as well as the
  product.
- **False precision in quantitative risk.** An ALE of \$361,427 implies accuracy you don't have. Round,
  and state your assumptions. Dollar signs are not facts.
- **Mistaking transfer for elimination.** Insurance repays money; it does not un-breach your data or
  restore trust — and it won't pay if your controls were negligent.
- **Silent acceptance.** A risk nobody treated because "we ran out of time" is **not** accepted — it is
  unmanaged. Acceptance is an explicit, signed decision by an accountable owner.
- **Chasing a zero-risk goal.** You cannot eliminate risk, and trying to bankrupts you. The goal is
  **reduction to within appetite**, then documented acceptance of the residual.
- **Compliance ≠ security.** Passing an audit means you met a minimum bar on a given day; it does not mean
  your actual risk is low. Use frameworks as a floor, not a ceiling.
- **A register nobody reads.** If the risk assessment doesn't reach the people with budget in language
  they act on, it changed nothing. Communication is part of the work, not an afterthought.
- **Forgetting third parties.** Your biggest risk may live in a vendor you never assessed. You can
  outsource the service, not the accountability.

## Detection and mitigation

For a governance discipline, "detection and mitigation" means **monitoring**: making sure a risk, once
assessed and treated, stays where you left it — and catching new risk early. The *monitor* step of the
lifecycle is where programs most often go stale.

- **Review on a schedule.** Re-score the top risks quarterly and the whole register at least annually.
  Record the review date in the register so you can see what has gone unexamined.
- **Review on trigger events.** A new system, a major new vulnerability (module 26), a failed control, a
  new vendor, an incident, a change in the business — any of these can move a risk and should prompt a
  re-assessment outside the schedule.
- **Watch key risk indicators (KRIs).** Pick a few measurable signals that a risk is rising — % of
  laptops encrypted, patch SLA compliance, phishing click-rate, backup-restore test results — and track
  them over time. A KRI crossing a threshold is your early warning, the risk equivalent of a detection
  rule firing.
- **Verify controls still work.** A treatment is only as good as the control behind it. Test backups by
  restoring them; confirm MFA is actually enforced; re-check that the decommissioned server is really
  gone. Untested controls quietly become residual risk.
- **Close the loop.** Feed everything new back into *identify*. The register is a living document; the
  moment it stops changing, it has stopped reflecting reality.

The mindset to carry out of this module: **security is the continuous management of risk down to an
acceptable, explicitly accepted level — not a project that finishes and not a state of zero risk.**

## Key takeaways

- **Risk = f(likelihood, impact).** Both factors matter; size them, combine them, rank by the result.
- The lifecycle is a loop: **identify → assess → treat → monitor**, forever.
- **Qualitative** (matrix/heat map) is fast triage; **quantitative** (`SLE = AV×EF`, `ALE = SLE×ARO`)
  speaks money and justifies spend. Mature programs use both and treat every number as an estimate.
- There are exactly four treatments — **mitigate, transfer, avoid, accept** — and whatever you do, a
  **residual risk** remains that someone must **explicitly accept** within the organisation's **appetite
  and tolerance**.
- The **risk register** is your audit trail, to-do list and accountability record. Every risk has an
  **owner**.
- Risk is the "R" in **GRC**; it plugs into **NIST CSF/RMF, ISO 27005/31000 and FAIR**, which all run the
  same loop with differing rigour. **Compliance is a floor, not security.**
- **Third-party/supply-chain** risk is yours even when the system isn't: outsource the work, not the
  accountability.
- **Communicate in business terms** — money, downtime, safety, reputation — to the few people who decide
  and own the consequences. Security is **risk reduction, not elimination.**

## Further reading

- NIST SP 800-30 Rev. 1 — *Guide for Conducting Risk Assessments.*
- NIST SP 800-37 Rev. 2 — *Risk Management Framework for Information Systems and Organizations.*
- NIST SP 800-39 — *Managing Information Security Risk.*
- NIST Cybersecurity Framework (CSF) 2.0 — the Govern/Identify/Protect/Detect/Respond/Recover functions.
- ISO/IEC 27005 — *Information security risk management*; ISO 31000 — *Risk management — Guidelines.*
- The Open Group — *Risk Analysis (O-RA)* and *Risk Taxonomy (O-RT)*, the standards behind **FAIR**;
  the FAIR Institute's introductory materials.
- ENISA — risk-management and risk-assessment guidance and interoperable framework inventory.
- NIST SP 800-161 Rev. 1 — *Cybersecurity Supply Chain Risk Management Practices.*
- MITRE ATT&CK (attack.mitre.org) — a catalogue of adversary techniques useful when enumerating threats
  in the *identify* step.
