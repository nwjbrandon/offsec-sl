# Investigation note & escalation decision — template

Copy this template and fill it in for the one alert you investigate in Lab Exercise 3. This *is* the
runbook: answering every field, in order, is the procedure. Keep it short — a manager should read it
in about a minute and know exactly what is going on and what you decided.

---

## Case

- **Case ID:** INC-________ (or the alert ID if not yet a declared incident)
- **Alert ID / source / time:**
- **Analyst / tier:**
- **Asset(s):**  ______________  **Asset tier:** ______  **User(s):** ______________

## 1. What fired, and when

> One or two sentences: which rule/detection fired, on what, at what time, and the raw signal.

## 2. What I found (enrichment & pivots)

> The quick context you gathered. Related alerts or events, what the EDR/SIEM/identity data shows,
> indicators (IPs, hashes, domains, accounts), whether there is a change ticket or known-good
> explanation, and whether the signal is corroborated by a second independent one.

- Related alerts:
- Affected asset / user / indicators:
- Known-good / change-ticket check:
- Corroboration:

## 3. Assessment

- **True positive or false positive:**  ______   **Confidence (low/med/high):** ______
- **Severity (your call, with asset criticality):**  ______   **Priority score:** ______
- **Scope (how far has it spread?):**

## 4. Decision — and why

- **Decision:**  [ ] close (benign/FP)   [ ] keep monitoring   [ ] escalate to Tier 2   [ ] declare incident
- **Why (one or two sentences, grounded in the evidence above):**

## 5. Next action & owner

- **Immediate next action:**
- **Owner / who is paged:**
- **SLA clock (triage / contain targets):**

## 6. Communication & hand-off

- **Who needs to be told now** (SOC manager / IR / legal / comms / asset owner):
- **Note for the next shift's hand-over:**

---

### Worked mini-example (unrelated throwaway alert, so it does not solve Exercise 3)

> **Alert:** A99 / Antivirus / 14:30 — adware PUP quarantined on a standard laptop (Tier2).
> **Found:** Single detection, auto-quarantined, no network callbacks, user installed a free PDF tool.
> No other alerts for this host. **Assessment:** TP (real but low-impact), confidence high, severity low,
> score 1×2=2, scope one host. **Decision:** close — threat was blocked, no further action. **Next:**
> notify user to use the approved software catalogue; owner = Tier 1. **Comms:** none; one line in
> hand-over. — This shows the shape; your Exercise 3 note will be a real escalation, not a close.
