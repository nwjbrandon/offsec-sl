# Answers: Fundamentals of Incident Response

Course: IR-200 · Module 02

Worked solutions for the Vega Dynamics lab (`VEGA-IR-2026-0147`). Read these only after
attempting the exercises. The complete key is in
[`solution_submission.json`](solution_submission.json); you can verify it end-to-end:

```bash
cd ../lab
docker compose up -d --build
curl -s -X POST localhost:8620/grade -H 'content-type: application/json' \
     --data-binary @../answers/solution_submission.json | jq .
# => score: 6, every check pass:true with its flag
```

Expected flags: `FLAG{frameworks_crosswalked}`, `FLAG{actions_phase_mapped}`,
`FLAG{raci_owners_assigned}`, `FLAG{team_and_staffing_selected}`,
`FLAG{decision_authority_located}`, `FLAG{ir_team_activated}`.

---

## Exercise 1 — Framework crosswalk

The whole trick is that the three frameworks describe the same arc at different resolutions.
Start from SANS (the finest, six steps) and fold it into the others.

**SANS → NIST** (group the active middle steps):

| SANS step | NIST phase | why |
|-----------|-----------|-----|
| preparation | `preparation` | identical |
| identification | `detection_and_analysis` | NIST's "detect + confirm + scope" = SANS "identify" |
| containment | `containment_eradication_recovery` | NIST groups the three active steps |
| eradication | `containment_eradication_recovery` | " |
| recovery | `containment_eradication_recovery` | " |
| lessons_learned | `post_incident_activity` | identical, different name |

**SANS → CREST** (collapse everything between Prepare and Follow Up into Respond):

| SANS step | CREST phase |
|-----------|-------------|
| preparation | `prepare` |
| identification / containment / eradication / recovery | `respond` |
| lessons_learned | `follow_up` |

**Dead end to avoid:** trying to find a separate CREST phase for "detect". CREST has only three
top-level phases; detection lives inside *Respond*. Passing check `crosswalk` means you resisted
inventing phases a framework does not have.

## Exercise 2 — Phase-map the responder actions (PICERL)

Read each action's *intent*:

| Action | PICERL | reasoning |
|--------|--------|-----------|
| act-1 maintain plan, tabletops, retainer | `preparation` | all happens *before* any alert |
| act-2 triage alert A-5521, confirm TP | `identification` | deciding "is this real?" |
| act-3 pull audit logs, build the timeline | `identification` | analysis/scoping is still Identification |
| act-4 disable account, block forwarding rule | `containment` | stop ongoing data loss, attacker still has the OAuth token |
| act-5 revoke/remove the malicious OAuth app | `eradication` | remove the attacker's actual foothold |
| act-6 forced reset + fresh MFA, restore rules, monitor | `recovery` | return to known-good and watch |
| act-7 post-incident review and report | `lessons_learned` | after the fact |
| act-8 build/tune the external-forwarding detection | `lessons_learned` | feedback loop into detection content |

**Key judgement:** act-3 (build the timeline) is *analysis* and belongs in Identification, not
Containment — analysis continues even as you contain. And act-4 (disable/block) is Containment,
not Eradication: it stops the bleeding but the OAuth grant (act-5) is still live until revoked.
Mixing those two up is the classic re-infection error.

## Exercise 3 — Assign RACI owners

The role **Responsible** (does the work) for each action:

| Action | Role | reasoning |
|--------|------|-----------|
| act-1 | `incident_manager` | owns the plan, the retainer and the exercise programme |
| act-2 | `soc_analyst` | triage is the SOC's core job |
| act-3 | `forensic_analyst` | evidence acquisition and timeline building |
| act-4 | `system_admin` | the identity admin makes the mechanical change (disable/block) |
| act-5 | `forensic_analyst` | finding and removing persistence everywhere is analysis-led |
| act-6 | `system_admin` | reset/re-enable/restore are IT operations |
| act-7 | `incident_manager` | owns the post-incident report |
| act-8 | `soc_analyst` | the SOC authors and tunes its own detection content |

**Pattern to see:** *analysis* work (act-3, act-5) stays with the forensic analyst even though it
spans NIST's containment/eradication; *mechanical change* (act-4, act-6) sits with IT/system admin
even when the SOC triggers it. The person who decides to disable an account is rarely the person
who clicks "disable".

## Exercise 4 — Team and staffing model

From `/org`:

- **Team model = `central`.** Vega runs *one* logical IR team (the 4-person HQ SOC, one plan, one
  escalation chain) serving HQ and three small sales offices. Remote offices served by a single
  team is still **central**. *Distributed* would require multiple logical teams, each with its own
  staff, coordinated by a shared process — Vega has none. *Coordinating* is a body that advises
  independent teams it does not command (a national CERT) — not this.
- **Staffing model = `partially_outsourced`.** Triage/SOC, legal and PR are in-house, but deep
  forensics and malware RE come from an MSSP on retainer. Internal + external = partial. (Not
  `fully_internal` because forensics is outsourced; not `fully_outsourced` because the SOC and
  decision functions are internal.)

**Trap:** reading "offices in four cities" as *distributed*. Geography is a red herring; count
*teams*, not *sites*.

## Exercise 5 — Locate decision authority

From `/escalation` and `/stakeholders`, the single owner of each decision:

| Decision | Owner | why |
|----------|-------|-----|
| esc-1 declare major incident / activate | `incident_manager` | the CSIRT lead declares and activates |
| esc-2 approve taking production ERP offline | `executive_sponsor` | business-disruptive action carries business risk; the COO owns it |
| esc-3 breach notification to customers/regulator | `legal_counsel` | a legal/regulatory decision, not a technical one |
| esc-4 media and customer messaging | `comms_lead` | all external messaging runs through Communications |

Regulatory questions, from the facts (mailbox held customer PII including **EU** data subjects,
and it was forwarded externally — a confirmed personal-data breach):

- `regulator_notification_required = true` — under the GDPR a personal-data breach likely to
  result in risk to data subjects must be reported to the supervisory authority.
- `notification_deadline_hours = 72` — GDPR Art. 33 requires notification "without undue delay and,
  where feasible, not later than 72 hours after having become aware."

**Trap:** letting the SOC analyst or the system admin "own" esc-2 or esc-3 because they are doing
the work. They *recommend*; the executive sponsor and legal counsel *own* those calls. Authority
lives with the role that carries the consequence.

## Exercise 6 — Activate the IR team (capstone)

With 1-5 green, the activation one-pager is:

- `activate = true`
- `incident_commander = incident_manager` — the role that owns the incident end-to-end,
  coordinates the responders and reports up.
- `team_model = central` — must match Exercise 4.
- `accountable_role = incident_manager` — in RACI there is exactly one **A** for the whole
  incident, and it sits with the person who answers for the outcome regardless of who performs
  each task. The MSSP forensic analysts are Responsible for their actions, but accountability
  cannot be outsourced.

**Why the capstone is gated:** a sound activation decision depends on knowing the phases, the
owners, the model and the escalation map. The gate enforces that order.

---

## Self-check quiz

1. In what order do the SANS PICERL steps run, and which single NIST phase covers three of them?
2. Which SANS step maps to NIST "Detection & Analysis", and why does building the incident
   timeline belong there rather than in Containment?
3. CREST has only three top-level phases. Name them, and say which one contains "identification"
   and "containment".
4. Vega serves four sites with one IR team. Is that central or distributed? What single fact would
   change the answer?
5. Vega's forensics come from an MSSP retainer while its SOC is in-house. What staffing model is
   that, and what can never be outsourced regardless?
6. Who owns the decision to take the production ERP offline, and who merely recommends it?
7. EU customer PII was forwarded to an external address. Is regulator notification required, and
   within how many hours of becoming aware?
8. How many Accountable (A) owners should a single task have in a RACI matrix, and why does the
   rule matter under pressure?
9. Why is reimaging a compromised host to "restore the service" (ITIL-style) a mistake in security
   incident response?
10. In the lab, who is the Accountable role for the whole incident even though the MSSP performs
    the forensic work?

### Answers

1. Preparation → Identification → Containment → Eradication → Recovery → Lessons Learned. NIST's
   **Containment, Eradication & Recovery** covers SANS containment + eradication + recovery.
2. **Identification**. Scoping and timeline-building are analysis; analysis continues while you
   contain, so the timeline work stays in Identification/Detection & Analysis, not Containment.
3. **Prepare, Respond, Follow Up.** Both identification and containment live inside **Respond**.
4. **Central** — one logical team serving multiple sites. It would become **distributed** only if
   each region had its own IR team with its own staff under a shared process.
5. **Partially outsourced.** The *accountability* for the incident (and for decisions like breach
   notification) can never be outsourced.
6. The **executive sponsor** (COO) owns it; the incident manager / responders recommend it.
7. **Yes** — a personal-data breach of EU data subjects. Within **72 hours** of becoming aware
   (GDPR Art. 33).
8. Exactly **one**. With two, no one truly owns it; with none, the task falls through the cracks
   when the room gets busy.
9. It optimises for service restoration and destroys forensic evidence (and may restore the
   attacker's persistence), breaking scoping and eradication — the opposite of IR's priorities.
10. The **incident_manager** — accountability stays in-house even when the work is on a retainer.
