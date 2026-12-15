# IR Intake Brief — LD-2026-0098

- **Opened:** 2026-12-16T07:30:00Z
- **Assigned to:** You (IR analyst, on-call for the initial impact assessment)
- **Reported by:** SOC Tier-2 (handed off from Containment)
- **Organisation:** Lumina Diagnostics, Inc. — telehealth diagnostics SaaS
- **Jurisdictions:** United States (HQ California; patients in 11 states) and the EU
  (patients in Germany and France via the EU data centre)
- **Current phase:** Detection/Analysis complete; host **contained**. You now produce the
  **initial impact assessment** that drives escalation and notification.

## What has already happened

Yesterday the SOC confirmed an intrusion: the public patient-portal front end
(`APP-WEB-01`) was compromised through an unauthenticated deserialization flaw and a web shell
was dropped. The host has since been isolated (Module 09) and the attacker's live access cut.
The adversary used the web shell to reach the back-end databases over the application network
before containment. Your job is **not** to contain or eradicate again — it is to answer, quickly
and defensibly: **how bad is this, who/what is affected, and what obligations does it trigger?**

## Your deliverable

A written **initial impact assessment** (`impact_assessment.json`) covering:

1. **Scope** — which systems were actually accessed, which data store(s) had sensitive data
   confirmed exposed, and how many records / EU data subjects are affected.
2. **Data exposure** — which data classifications were exposed and which regulatory frameworks
   are therefore in scope.
3. **CIA impact** — confidentiality / integrity / availability ratings (0-4).
4. **Severity** — the data-sensitivity and scope factors, the computed severity score, and the
   band, per `06_severity_rubric.md`.
5. **Notification triggers** — which regulatory/contractual obligations fire, per
   `07_notification_matrix.md`.
6. **Escalation** — the escalation decision the assessment drives.

See `08_submission_schema.md` for the exact schema and submit to the grader (lab README).

## Ground truth, constraints and known gaps

1. **Assess confirmed facts; flag the uncertain ones.** Over-scoping ("everything is breached")
   causes needless, costly notifications and panic; under-scoping hides a reportable breach. Scope
   to what the evidence supports, and record what remains uncertain.
2. **Missing-log window.** The `DB-PATIENTS-01` database **audit log is unavailable** between
   `2026-12-15T02:10Z` and `02:55Z` (a log-rotation misconfiguration). Perimeter netflow still
   covers that window. You cannot prove what queries ran then, but you can see what left the
   network. Decide how this uncertainty affects your confirmed scope vs your notification posture.
3. **Not all alerts are access.** A detection firing on a host is not proof the host was
   compromised. Correlate the detection timeline with the access evidence before you scope a system
   in.
4. **Data is not uniform.** Read `05_data_flow_notes.md`: some stores hold regulated data, one
   holds only de-identified data, and cardholder data lives in a separate vault. "A database was
   touched" does not by itself mean "regulated data was exposed."
5. **Awareness time.** For regulatory clocks, treat the organisation's point of **awareness** as
   the SOC confirmation at `2026-12-16T07:30Z` (this ticket). The GDPR Art. 33 clock runs 72 hours
   from here.

> Fictional scenario. All external addresses are from documentation ranges (`203.0.113.0/24`,
> RFC 5737) and internal addresses are RFC 1918. Nothing here points at a real system, person or
> organisation. Everything runs locally on hardware you own.
