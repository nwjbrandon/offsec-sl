# Harborview Logistics — Preparation posture (as of 2026-12-01)

A snapshot of the Preparation-phase controls that existed *before* the 2026-12-05 incident.
Read this the way a responder reads it during the post-incident review: each control that was
missing becomes a line in the "what let this happen / what slowed us down" list.

| id   | control                                              | state   | notes |
|------|------------------------------------------------------|---------|-------|
| p1   | Written IR plan, reviewed in the last 12 months      | present | last tabletop 2026-10, jump kit refreshed |
| p2   | Centralised logging (Sysmon + EDR shipped to SIEM)   | present | 90-day retention; this is why you have the telemetry below |
| p3   | EDR agent deployed on all servers and workstations   | present | FS01's EDR is what finally raised the alarm |
| p4   | Asset inventory with owners and criticality          | present | see asset_inventory.csv |
| p5   | MFA enforced on the remote-access VPN                | ABSENT  | VPN accepts username + password only |
| p6   | Offline / immutable backups, with tested restores    | ABSENT  | backups exist on BKP01 but are online, domain-joined, and restores were never tested |
| p7   | Named out-of-hours on-call and escalation contacts   | present | 24x7 rotation |
| p8   | Network segmentation between workstations and servers | partial | flat /16; servers and workstations reach each other on SMB |

Preparation does not stop an incident by itself — but every gap here maps to either *how the
attacker got in* or *how hard the clean-up will be*. Keep that mapping in mind; the final
exercise asks you to name the two gaps that mattered most.
