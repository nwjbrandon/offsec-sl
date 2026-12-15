# Post-mortem report template — IR-2026-0455

The structure your `postmortem.json` must fill. A written report would use these as headings; the JSON
submission mirrors them so the grader can check completeness and correctness. A good incident report is
written **top-down**: a leader reads only the executive summary and metrics; a technical reader continues
into the timeline, root cause and remediation.

```
1. Metadata
   - incident_id (IR-2026-0455), classification, report author, date, status

2. Executive summary                    [non-technical, one paragraph]
   - what happened, to which asset, how it was exploited, impact, current status/outcome

3. Timeline                             [oldest-first, ISO-8601 timestamps]
   - initial access -> detection -> containment -> eradication -> recovery -> closure

4. Root-cause analysis                  [5-whys]
   - symptom -> whys ladder -> root cause (not the symptom)

5. Impact                               [confidentiality / integrity / availability / business]
6. Metrics                              [dwell time, MTTC, time to recover]

7. What worked / What didn't            [BLAMELESS — process & system, never individuals]

8. Remediation plan                     [prioritised, OWNED, mapped to the incident]
   - each action: owner (role), priority, category, what it addresses, due date
   - must include: the root-cause fix, detection improvements, preventive controls

9. Lessons learned
10. Distribution                        [who receives it, in what form]
```

## Writing guidance

- **Executive summary first, and self-contained.** Assume the reader stops after it. No jargon, no IOCs;
  name the asset (WEB01) and what was exploited (the ParcelTrack upload flaw / CVE-2026-48155).
- **Root cause is not the symptom.** "A web shell was uploaded" is the symptom. The cause is the
  *unpatched, unauthenticated-upload vulnerability on an un-inventoried internet-facing app*. The 5-whys
  method forces you past the first answer.
- **Every remediation action has a single named owner role and a priority.** An action with no owner is a
  wish, not a plan. Map each one to the finding it fixes ("addresses").
- **Blameless.** Describe gaps as missing controls or processes ("no file-integrity monitoring on the web
  root"), never as a person's mistake. This is what gets people to report honestly next time. The grader
  rejects blaming language.
- **Distribution is tiered.** Leadership gets the summary + metrics + remediation owners/dates; the
  technical team and SOC get the full report with IOCs and detection logic. Name both audiences.

See `08_postmortem_catalog.md` for the exact field values and `submission.example.json` for the JSON
skeleton.
