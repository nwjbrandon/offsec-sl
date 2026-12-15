# Response log / debrief notes — IR-2026-0455

Rough notes gathered at the blameless retro meeting (2026-12-16). These are the raw material for the
"what worked", "what didn't" and "lessons learned" sections. **Reframe every gap as a process/system
issue** when you write the report — the post-mortem is blameless, and the grader rejects
individual-blaming language.

## Went well

- Once the beacon was flagged, **triage-to-containment took 25 minutes** — the containment playbook
  (M09) and the EDR host-isolation capability worked exactly as drilled.
- **Evidence handling was clean:** disk and memory images were taken before any eradication, hashes
  verified, chain of custody intact — legal hold was never at risk (M07-08 discipline paid off).
- The **rebuild-vs-clean call was made correctly and quickly** (M10): the rootkit + root compromise made
  it an obvious rebuild, and only pre-intrusion data was restored.
- The **comms plan (M04) was ready**: a maintenance page and holding statement existed, so the ~48h
  downtime did not turn into an improvised public message.

## Did not go well (as gaps, not blame)

- **Detection was slow — ~77 h dwell.** The C2 beacon used ordinary outbound HTTPS to an address on no
  block-list, and nothing watched the web root for new executables, so only behavioural correlation
  eventually caught it. *Gap: no egress-beaconing detection; no file-integrity monitoring on the web
  root.*
- **ParcelTrack was outside the patch-management/asset inventory.** The DMZ host ran 2.3.1 while 2.3.4
  (the security fix) had been available for weeks, and no one was tracking the release feed. *Gap: an
  internet-facing app was not inventoried or patch-managed.*
- **No golden-image / build pipeline for WEB01 existed before the incident** — the rebuild had to be
  assembled partly by hand, which slowed recovery. *Gap: no pre-built known-good image for DMZ hosts.*
- **Backups were not verified against the intrusion window up front** — the team had to spend time
  confirming which restore point predated 2026-12-11. *Gap: no routine "last-known-good" marker on
  backups.*
- **The fleet was never checked for other vulnerable ParcelTrack instances** during the incident — still
  open at report time. *Gap: remediation stopped at the one affected host.*

## Open questions raised at the retro

- Could confirmed vs. suspected exfiltration be settled? (No — only the low-bandwidth beacon was observed.)
- Should DMZ apps be in a separate, stricter patch SLA? (Recommended — becomes a remediation item.)
- Who owns the ParcelTrack release-monitoring going forward? (Unassigned — the remediation plan must
  give every action a named owner role.)
