# Incident Ticket VEGA-IR-2026-0147

- **Organisation:** Vega Dynamics (mid-size precision-manufacturing firm)
- **Opened:** 2026-11-03 08:12 UTC by SOC tier-1 (auto-escalated from SIEM alert A-5521)
- **Current status:** OPEN — triage complete, response in progress
- **Short description:** Suspected business email compromise of a finance mailbox following a
  phishing-driven OAuth application-consent grant. Attacker created inbox forwarding/hiding
  rules. Customer PII (including EU data subjects) is present in the affected mailbox.

## Summary of what is known

A finance clerk (user `j.okafor@vega-dynamics.example`) approved an OAuth consent prompt for an
application named "Invoice Sync Pro" after clicking a link in a spoofed supplier email. The
application was granted mailbox read and mail.send permissions. Within minutes an inbox rule was
created that forwards all mail containing "invoice" or "payment" to an external address and moves
the originals to RSS Subscriptions. Two sign-ins to the mailbox originated from a hosting-provider
ASN the user has never used.

The mailbox contains customer purchase orders with names, addresses and bank details, including
customers in the EU.

## Actions taken / planned (see actions.json for the structured list)

The responder-action list, org profile, stakeholder roster and framework reference are served by
the lab grader. Your job is to classify, phase-map, assign owners and produce an activation
decision — not to perform the remediation.
