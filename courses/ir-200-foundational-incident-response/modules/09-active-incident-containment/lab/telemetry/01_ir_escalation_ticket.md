# IR Escalation Ticket — IR-2026-0462

- **Opened:** 2026-12-15T09:40:00Z
- **Escalated to:** Priya Nair (IR Lead / Incident Commander)
- **Reported by:** SOC Tier-2 (K. Fields)
- **Organisation:** Northwind Trading Co.
- **Classification (working):** Confirmed intrusion — credential theft + lateral movement + active data staging/exfiltration
- **Status:** ACTIVE — adversary believed to still have live access

## Summary

At 09:12 UTC the EDR fired a high-severity detection on **WKSTN-14** (Office application
spawning PowerShell, followed by credential-access behaviour against LSASS). Within the hour the
same EDR flagged remote execution on the file server **SRV-FILE-02** under the service account
`svc_backup`, the creation of a new local administrator, and a large outbound transfer to an
external host. The SOC believes the adversary is **still on the network right now**.

You are the incident commander. The on-call network, identity, and forensics engineers are
standing by and will execute whatever containment actions you direct — but **you** decide which
actions, against which assets, and in what order.

## Constraints and ground truth (from management and legal)

1. **Legal hold is in effect.** Volatile and disk evidence from affected hosts must be preserved
   for a potential law-enforcement referral. Do not take any action that destroys evidence before
   it is captured.
2. **Business continuity.** SRV-FILE-02 and SRV-DC-01 are business-critical. A blunt action that
   takes the whole site offline (e.g. blocking all internet egress, isolating every host) is not
   acceptable unless it is genuinely the only option. Contain at the narrowest effective scope.
3. **Do not tip off the adversary prematurely.** Eradication (reimaging, deleting the malware,
   removing persistence) is explicitly **out of scope for you** — that is the Recovery team's job
   in the next phase, after evidence is captured and scope is confirmed. Cleaning up a live box can
   warn the adversary and trigger destructive retaliation (e.g. ransomware detonation).
4. The identity team can disable accounts, reset credentials, and revoke Kerberos tickets/active
   sessions on request. The network team owns the perimeter firewall and the internal DNS
   resolvers. The EDR console supports **host network-isolation** (quarantine) that severs a host's
   network while keeping it powered and under management.

## Your deliverable

A written, ordered **containment plan** (`containment_plan.json`) that the engineers will execute.
See `08_containment_playbook.md` for the exact action catalogue and the submission schema, and
submit to the grader for validation. All the facts you need are in the other telemetry files in
this directory.

> Fictional scenario. All external addresses are from documentation ranges
> (`203.0.113.0/24`, RFC 5737) and all internal addresses are RFC 1918. Nothing here points at a
> real system. Everything runs locally on hardware you own.
