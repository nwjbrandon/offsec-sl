# Answers: Risk Management in Cybersecurity

Course: SEC-100 (Cybersecurity Essentials) · Module 33 · Level 100

Worked solutions for every lab exercise, with the reasoning and the judgment calls spelled out. All
numbers below come straight from `lab/data/` and the rubric in `lab/scenario.md`. Try each exercise before
reading its answer.

A filled-in `submission.json` that passes all four graded checks:

```json
{
  "ale": {
    "Q-01": {"sle": 720000, "ale": 360000},
    "Q-02": {"sle": 60000,  "ale": 120000},
    "Q-03": {"sle": 200000, "ale": 50000}
  },
  "ratings": {
    "R-01": {"likelihood": 4, "impact": 5, "rating": "Critical"},
    "R-02": {"likelihood": 3, "impact": 4, "rating": "High"},
    "R-03": {"likelihood": 4, "impact": 3, "rating": "High"},
    "R-04": {"likelihood": 3, "impact": 4, "rating": "High"},
    "R-05": {"likelihood": 2, "impact": 5, "rating": "Medium"},
    "R-06": {"likelihood": 2, "impact": 2, "rating": "Low"}
  },
  "highest_priority_risk": "R-01",
  "treatments": {
    "R-01": "mitigate", "R-02": "mitigate", "R-03": "mitigate",
    "R-04": "avoid", "R-05": "transfer", "R-06": "accept"
  }
}
```

```bash
cd ../lab
cp submission.template.json submission.json   # then fill in as above
python3 check.py                              # Score: 4/4
```

---

## Exercise 1 — Orient yourself

- **Six assets** (`data/assets.json`). The **highest-value** is the EHR database, A-EHR, at
  \$1,200,000 — unsurprising, since it is the core clinical system and holds all the PHI. (The backup NAS,
  A-BACKUP, is close at \$900,000 because losing it means losing the ability to recover.)
- **Internet-facing:** only the appointment portal (A-PORTAL). **Holds PHI:** A-EHR, A-PORTAL, A-LAPTOP,
  A-BILLING, A-BACKUP — everything except the check-in kiosk (A-KIOSK). Internet exposure and PHI are the
  two things that push impact up, so expect those risks to score highest.
- **R-01 as a risk statement:** *"Ransomware encrypts the EHR database because backups are never
  test-restored and the EHR is not segmented, halting patient care and exposing all patient records."*
  Note the shape: threat (ransomware) + vulnerability (untested backups / no segmentation) + asset (EHR) +
  consequence (care stops, PHI exposed). "Ransomware" alone is a threat, not a risk.

```python
import json
assets = json.load(open("data/assets.json"))["assets"]
print(len(assets))                                              # 6
print(max(assets, key=lambda a: a["replacement_and_impact_value_usd"])["asset_id"])  # A-EHR
```

## Exercise 2 — Qualitative risk register

Apply the rubric to each risk. Likelihood comes from the `frequency_phrase`; impact from
`worst_case_cost_usd` plus the `patient_safety`/`mass_phi` flags.

| Risk | Asset | Freq phrase → **L** | Cost / flags → **I** | Score L×I | **Rating** |
|------|-------|--------------------|----------------------|-----------|------------|
| R-01 | EHR / ransomware | likely → **4** | \$750k **and** patient_safety+mass_phi → **5** | 20 | **Critical** |
| R-02 | Portal / SQLi | possible → **3** | \$200k (→ \$100-500k) → **4** | 12 | **High** |
| R-03 | Laptop / loss | likely → **4** | \$60k (→ \$25-100k) → **3** | 12 | **High** |
| R-04 | Billing / EOL exploit | possible → **3** | \$250k (→ \$100-500k) → **4** | 12 | **High** |
| R-05 | EHR / breach liability | unlikely → **2** | \$900k + mass_phi → **5** | 10 | **Medium** |
| R-06 | Kiosk / shoulder-surf | unlikely → **2** | \$10k (→ \$5-25k) → **2** | 4 | **Low** |

Reasoning worth noting:

- **R-01** maxes out impact because the flags trip the top band: patient safety and a mass PHI breach both
  force Impact 5 on their own, regardless of the dollar figure. Combined with a *likely* frequency, that
  is the clinic's one Critical.
- **R-03 vs R-04** both land on 12/High but for different reasons: R-03 is *likely but moderate* (frequent
  small losses), R-04 is *possible but major* (rarer, bigger). Same score, different shape — which is why
  you keep L and I visible, not just the product.
- **R-05** is *Medium* (10) because, although the impact is catastrophic (mass PHI), a full-scale breach
  is only *unlikely* in a given year. This is the classic "low-likelihood, high-impact" risk that
  qualitative scoring can under-rate — note it for the treatment step.

The grader checks that each rating is the correct band for your L×I **and** that your L/I scores match the
rubric facts, so an internally consistent but mis-scored answer still fails check 2.

## Exercise 3 — Quantitative ALE

`SLE = AV × EF`, then `ALE = SLE × ARO`, from `data/quantitative.json`:

| Scenario | AV | EF | **SLE** | ARO | **ALE** |
|----------|-----|-----|---------|------|---------|
| Q-01 EHR ransomware | \$1,200,000 | 0.60 | **\$720,000** | 0.5 | **\$360,000/yr** |
| Q-02 Lost laptop | \$80,000 | 0.75 | **\$60,000** | 2 | **\$120,000/yr** |
| Q-03 Portal breach | \$500,000 | 0.40 | **\$200,000** | 0.25 | **\$50,000/yr** |

**Highest ALE: Q-01 at \$360,000/year** — the same risk that topped the qualitative table. Good: the two
methods agreeing is a sanity check.

Control cost/benefit (`control` block = the AV/EF/ARO *after* the control):

- **Q-01** — tested offline backups + EDR + segmentation, \$40k/yr, drops EF 0.60→0.15:
  ALE_after = (1,200,000 × 0.15) × 0.5 = **\$90,000**. Benefit = 360,000 − 90,000 − 40,000 =
  **\$230,000/yr avoided.** Clearly worth it.
- **Q-02** — full-disk encryption, \$15k/yr, drops EF 0.75→0.05:
  ALE_after = (80,000 × 0.05) × 2 = **\$8,000**. Benefit = 120,000 − 8,000 − 15,000 =
  **\$97,000/yr avoided.** Very worth it — cheap control, big return.
- **Q-03** — patch + input validation, \$12k/yr, drops EF 0.40→0.10:
  ALE_after = (500,000 × 0.10) × 0.25 = **\$12,500**. Benefit = 50,000 − 12,500 − 12,000 =
  **\$25,500/yr avoided.** Still a net win.

All three controls return more than they cost — a tidy illustration that in a neglected environment the
cheap, basic controls (encryption, backups, patching) are almost always the best buys.

```python
import json
for s in json.load(open("data/quantitative.json"))["scenarios"]:
    sle = s["asset_value_usd"]*s["exposure_factor"]
    ale = sle*s["aro"]
    print(s["scenario_id"], int(sle), int(ale))
# Q-01 720000 360000 / Q-02 60000 120000 / Q-03 200000 50000
```

## Exercise 4 — Treatment for each risk

One best call per risk. Each leaves a residual that someone must accept.

| Risk (rating) | **Treatment** | Why | Residual |
|---------------|---------------|-----|----------|
| R-01 Critical | **mitigate** | Effective controls exist and pay for themselves (Q-01: \$230k/yr benefit) — tested offline/immutable backups, EDR, segmentation. Appetite forbids accepting patient-safety risk, so it must be driven down. | A much smaller residual ransomware risk (ALE ~\$90k), accepted by the board. |
| R-02 High | **mitigate** | A known, patchable injection flaw on an internet-facing PHI app. Patch and add server-side input validation (module 36). | Residual portal risk after patching; accept within tolerance. |
| R-03 High | **mitigate** | Full-disk encryption is cheap and makes a lost laptop a non-event (Q-02: \$97k/yr benefit). | Residual risk of a lost *powered-on, logged-in* device — small; accept. |
| R-04 High | **avoid** | The billing OS is end-of-life with a **defunct vendor** — it can never be patched, so mitigation can't actually close the hole. Decommission and replace the application. | Once retired, the risk is eliminated; residual is the migration project's own risk. |
| R-05 Medium | **transfer** | A catastrophic-but-unlikely financial/legal tail (fines, breach-notification, lawsuits) that technical controls can't remove. Buy **cyber-insurance** to cover the residual money — *in addition to* the R-01/R-02 technical fixes, not instead of them. | The non-financial harm (reputation, care disruption) still remains and is accepted. |
| R-06 Low | **accept** | Within appetite and tolerance: trivial impact, cheap screen already auto-clears. A privacy filter costs more attention than the risk justifies. | Minor residual shoulder-surfing risk, formally accepted and recorded by the practice manager. |

Common mis-calls the grader rejects:

- **R-04 as "mitigate."** You cannot patch software whose vendor no longer exists; "mitigate" here would be
  wishful thinking. The honest options are *avoid* (retire it) or *transfer*/*accept* the residual — and
  for a High-rated PHI system the board's tolerance says you can't just accept it, so **avoid**.
- **R-05 as "mitigate."** The technical breach risk is handled under R-01/R-02; R-05 is specifically the
  *residual financial liability*, which is the textbook case for **transfer**.
- **R-06 as "mitigate."** Spending on a Low risk that is within appetite is wasted budget. **Accept** and
  document it — that *is* a valid, deliberate treatment.

## Exercise 5 — Highest-priority risk

**R-01 (EHR ransomware)** — the only **Critical** (score 20), the **highest ALE** (\$360k/yr), and the one
risk that hits the board's zero-appetite line for patient safety. It wins on every axis. Everything else is
High or below. `highest_priority_risk: "R-01"`.

A note on priority vs. order: R-02, R-03 and R-04 all score 12. A tie like this is where you stop trusting
the single number and look at shape and cost: R-03's mitigation is the cheapest and fastest win
(encryption), so it is a sensible *second* thing to do even though it shares a score with the others. The
grader only asks for the single top risk, but in practice you would sequence the rest by
cost-to-fix and ALE.

## Exercise 6 — Leadership brief (model answer)

> **To:** Rivermark Clinic Board **From:** Security Analyst **Re:** First cybersecurity risk assessment
>
> We assessed six risks against the board's stated appetite (no tolerance for patient-safety or
> patient-record risk). Three need your decision; the rest are being handled within IT.
>
> **1. Ransomware against our patient-record system — our single biggest risk.** A ransomware attack is
> *likely* and would stop patient care and expose all patient records. We estimate it costs us about
> **\$360,000 a year** in expected losses. A programme of tested offline backups, modern endpoint
> protection and network separation costs about **\$40,000 a year** and would remove roughly **\$230,000**
> of that annual risk. This risk is **Critical** and sits outside the board's tolerance — it cannot be
> accepted as-is. **We recommend the board fund this now.** Residual risk after the fix is modest and we
> ask the board to accept it.
>
> **2. Unencrypted staff laptops.** Laptops leave the building daily with patient data and are not
> encrypted; one was lost last year. Encryption costs about **\$15,000 a year** and removes almost all of
> an estimated **\$120,000/year** exposure. **Recommend: approve** — the cheapest, highest-return fix we
> have.
>
> **3. End-of-life billing server.** Its software can never be patched (the vendor no longer exists), so we
> cannot secure it in place. **Recommend: fund its replacement and retire the old server** (risk
> *avoidance*). This is a High risk on a system holding patient data, so it also needs a board decision.
>
> **Also in train (no decision needed):** patching the public appointment portal; buying cyber-insurance to
> cover the financial fallout of a major breach (which money alone can't prevent); and accepting the minor
> waiting-room kiosk privacy risk, which is within tolerance.
>
> **What we need from the board today:** approval to fund items 1-3, and formal acceptance of the small
> residual risks that remain after we act.

Why it works: money and patient impact, not CVEs; the top few risks only; a clear ask; and explicit
acceptance of residual risk by the people with the authority to own it.

---

## Self-check quiz

1. State the central relationship of risk in words, and name the two inputs.
2. A single event would cost \$250,000 and you expect it once every four years. What is the ALE?
3. What is the difference between **risk appetite** and **risk tolerance**?
4. You buy cyber-insurance for a data-breach risk. Which treatment option is that, and what does it
   *not* do?
5. A risk is rated Low and is within the organisation's tolerance, so the manager decides to do nothing
   and records that decision. Is that a valid treatment? Name it.
6. Define **residual risk** and say who is supposed to accept it.
7. Why can a "possible but major" risk and a "likely but moderate" risk end up with the same qualitative
   score, and why should you still treat them differently?
8. Your vendor is breached and your customer data leaks. Can you point to the vendor and say the risk was
   theirs? Explain.
9. What does the **"R"** in GRC stand for, and how does risk connect governance and compliance?
10. A control costs \$50,000/year and reduces a risk's ALE from \$70,000 to \$40,000. Should you buy it,
    on ALE grounds alone?

### Answers

1. **Risk is a function of likelihood and impact** — `Risk = f(Likelihood, Impact)`. The two inputs are how
   *probable* an event is and how much it would *hurt*. Both are needed; neither alone is a risk.
2. `ALE = SLE × ARO`. SLE = \$250,000 (the single-event cost). ARO = 1/4 = 0.25. **ALE = 250,000 × 0.25 =
   \$62,500/year.**
3. **Appetite** is the broad, strategic amount/type of risk the organisation is willing to take, set by
   leadership ("no risk to patient safety"). **Tolerance** is the specific, usually measurable threshold
   for a given risk ("no internet-facing residual risk above High"). Appetite is the policy; tolerance is
   the limit you check each risk against.
4. **Transfer** (share). It shifts the *financial* consequence to the insurer, but it does **not** prevent
   the breach, restore the data, undo the downtime or repair reputation — and the insurer may refuse to pay
   if your controls were inadequate.
5. **Yes — this is risk acceptance.** Acceptance is a legitimate treatment *when it is a deliberate,
   documented decision* by someone with authority, and the risk is within tolerance. (What is *not*
   acceptance is ignoring a risk silently because you "ran out of time.")
6. **Residual risk** is the risk that remains *after* a treatment/control is applied (as opposed to the
   inherent risk before treatment). An accountable owner within the organisation must **explicitly accept**
   it; security never reduces risk to zero.
7. Because the qualitative score is Likelihood × Impact, and `possible(3) × major(4) = likely(4) ×
   moderate(3) = 12`. The *shape* differs: one is rare-but-big, the other frequent-but-smaller, so the
   right controls differ (e.g. recovery/insurance vs. reducing frequency). Keep L and I visible, not just
   the product.
8. **No.** You can outsource the work (and transfer *some* financial risk by contract/insurance), but you
   **cannot outsource accountability**. Your customers and regulator hold *you* responsible for data you
   collected, which is why third-party/supply-chain risk must be assessed and monitored like your own.
9. **Risk.** Governance sets the direction and risk appetite; **risk** management prioritises where to
   spend to meet it; compliance sets external, non-negotiable minimums (laws, standards, contracts). Risk
   is the engine that connects leadership's intent to concrete action, with compliance as a floor.
10. **No — not on ALE alone.** The control removes \$70,000 − \$40,000 = \$30,000 of annual loss but costs
    \$50,000, a net loss of \$20,000/year. Unless a compliance mandate or an un-modelled factor (safety,
    reputation) justifies it, the spend is not worthwhile; look for a cheaper control or accept the risk.
