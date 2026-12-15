# #ir-2026-0417 — ops channel (chronological, times in UTC)

> This is where the live coordination happened. Pull the case ID, severity decision, ticket open
> time, task assignments/owners, containment actions and times, and the resolution time out of this
> thread. People are sloppy in chat — the case record must not be.

**2026-12-10 08:38 — r.santos (IR lead):** Picking this up from a.chen's escalation. Opening a case.
Given data was staged and ~2.3 GB left the building, I'm classifying this as a **data breach** and
setting severity **high**. Case number is **IR-2026-0417**. I'm the handler.

**08:40 — r.santos:** Case IR-2026-0417 opened. Status: investigating. Let's divide and conquer.

**08:42 — r.santos:** Task board:
- `TSK-01` acquire volatile memory from WKSTN-07 → **d.okafor**
- `TSK-02` acquire disk image of WKSTN-07 → **d.okafor**
- `TSK-03` isolate WKSTN-07 from the network → **t.nguyen**
- `TSK-04` disable `svc_fileadmin` and force a credential reset → **t.nguyen**
- `TSK-05` block `cdn-sync-update.net` / `198.51.100.23` at the proxy and perimeter firewall → **s.patel**
- `TSK-06` notify stakeholders (legal + exec on-call) re: data breach → **r.santos**

**08:51 — a.chen:** EDR export is done and in the vault (that's E-003).

**09:35 — d.okafor:** TSK-01 in progress — grabbing RAM on WKSTN-07 now.

**10:25 — d.okafor:** TSK-01 done, memory image E-001 sealed in the vault. Starting the disk image
(TSK-02).

**11:00 — t.nguyen:** TSK-03 **done** — WKSTN-07 is isolated (switchport shut + EDR network-contain).
That stops the active C2 and any further exfil. Calling this our containment point.

**11:08 — d.okafor:** TSK-02 done, disk image E-002 in the vault.

**12:30 — t.nguyen:** TSK-04 done — `svc_fileadmin` disabled and password reset, and I pulled its
sessions on SRV-FILE01. SRV-FILE01 isolated too for imaging.

**13:00 — s.patel:** TSK-05 done — C2 domain and IP blocked at proxy and firewall, sinkholed internally.

**13:40 — r.santos:** TSK-06 done — legal and the exec on-call briefed; legal is tracking breach
notification obligations given Finance data.

**2026-12-11 15:00 — r.santos:** Eradication and recovery complete — WKSTN-07 reimaged, SRV-FILE01
cleaned and validated, credentials rotated, monitoring in place. Marking the incident **resolved**
and the case **closed**. Post-mortem (Module 12) scheduled. Handing the case file to the DFIR team
for the write-up.
