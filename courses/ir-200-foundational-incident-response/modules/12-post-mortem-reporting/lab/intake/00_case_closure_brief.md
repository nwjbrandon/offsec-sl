# Case closure brief — IR-2026-0455 (Calder Shipping Co.)

**Classification:** malware / unauthorized access (public web-server compromise)
**Host:** `WEB01` · Ubuntu 22.04.4 LTS · public-facing (DMZ) · ran the **ParcelTrack** customer portal
(PHP app behind Apache 2.4).
**Current state:** **ERADICATED and RECOVERED.** WEB01 was rebuilt from a golden image, patched, and
returned to production in phases on 2026-12-16. The incident is in its **post-incident (lessons-learned)
phase** — this module.

This is the capstone of the course. The same incident runs through the earlier modules:

| Phase | Module | What was produced |
|-------|--------|-------------------|
| Detection & analysis | M06 | the SOC detection that opened the case |
| Digital forensics | M07 | disk (E-001) and memory (E-002) images with verified hashes |
| Case management | M08 | the case record, asset list and reconstructed intrusion timeline |
| Containment | M09 | WEB01 moved to an isolated quarantine VLAN; C2 cut |
| Eradication & recovery | M10 | the `remediation_plan.json` — rebuild, patch, rotate, validate, restore |
| Initial impact assessment | M11 | the scope and business-impact assessment |
| **Post-mortem reporting** | **M12 (here)** | **this report** |

## What happened, in brief

On **2026-12-11T03:14Z** an unauthenticated attacker uploaded a PHP web shell (`thumb.php`) to WEB01 by
abusing an arbitrary-file-upload flaw (**CVE-2026-48155**) in the running **ParcelTrack 2.3.1** portal.
From that web shell they escalated to **root** and planted **eight** redundant persistence mechanisms
(a cron beacon, a systemd service + timer, a UID-0 `ftpadmin` account, a root `authorized_keys`
backdoor, a SUID-root `.sysd` bind shell, and an `/etc/ld.so.preload` userland rootkit). The host beaconed
to C2 `203.0.113.66` every 10 minutes.

The SOC **detected** the activity on **2026-12-14T08:40Z** by correlating the periodic outbound beacon
with the unexpected PHP file, **contained** WEB01 at **09:05Z**, imaged it, then (M10) **rebuilt** it from
a golden image, upgraded ParcelTrack to **2.3.4**, rotated every on-host secret, validated the rebuild
off-host, deployed recurrence detections, and **restored** WEB01 to production on **2026-12-16**. A 14-day
recurrence watch window is open.

## Your job in this module

Write the **post-mortem report** (`postmortem.json`) and the **prioritised remediation plan** that follow
a closed incident. The artifacts in this directory are the inputs; the grader is the review the report
gets before sign-off and distribution.

1. **Executive summary** — the whole incident in one leadership-readable paragraph.
2. **Timeline** — reconstruct it from `01_incident_timeline.csv`, oldest-first.
3. **Root-cause analysis** — a **5-whys** chain from the symptom to the true cause (`02_root_cause_evidence.md`).
4. **Impact + metrics** — quantify it (`04_impact_and_scope.md`, `05_metrics_inputs.md`).
5. **What worked / what didn't** — a **blameless** retrospective (`06_response_log.md`).
6. **Remediation plan** — prioritised, **owned**, mapped to the incident, including **detection improvements**.
7. **Lessons learned** and a **distribution** list.

> Fictional scenario. All external addresses are documentation-range (C2 `203.0.113.66`, TEST-NET-3);
> internal addresses are RFC 1918. Everything is local and owned by you. Do not point any part of this at
> a third-party or public system.
