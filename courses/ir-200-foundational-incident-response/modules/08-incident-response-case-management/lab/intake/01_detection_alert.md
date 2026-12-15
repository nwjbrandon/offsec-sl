# SIEM escalation — forwarded to IR on-call

**From:** SOC Tier-2 (a.chen)
**Sent:** 2026-12-10 08:15 UTC
**Subject:** Escalation — confirmed intrusion, WKSTN-07 (jmartin)

Confirmed true-positive after triage this morning. Correlated SIEM alerts going back to
*yesterday afternoon* (2026-12-09). This is not a one-off — there's a full chain.

What I can see so far (all times converted to **UTC**; our Sysmon/EDR is UTC, the proxy was EST and
I've already normalised it):

- Patient zero: **WKSTN-07** (10.0.12.37), user **jmartin**.
- Yesterday **14:02** jmartin opened an emailed attachment `invoice_q4_remittance.docm`. One minute
  later (**14:03**) WINWORD spawned encoded PowerShell that beaconed out to
  **cdn-sync-update.net / 198.51.100.23** over 443. That domain is low-reputation, registered 11 days
  ago.
- **14:20** we see an LSASS memory dump (`comsvcs.dll MiniDump`) on the same host — credential theft.
- **16:45** lateral movement: PsExec from WKSTN-07 into **SRV-FILE01** (10.0.20.15) using a service
  account **svc_fileadmin**.
- Late last night **22:30** a ~2.3 GB outbound transfer from WKSTN-07 to the same C2 IP — looks like
  exfil of data staged off the Finance share.

I detected/confirmed this at **08:15 today (2026-12-10)**. Nothing contained yet — handing to IR to
open a case and run it. I've exported the EDR records that back all of the above (see the acquisition
log).

Note: our authorised vulnerability scanner **SCAN01 (10.0.5.9)** also hit tcp/445 on several hosts
last night — that's the scheduled Tuesday scan, not the attacker. Don't let it muddy the IOCs.
