# Engagement scope & rules of engagement (fill this in first)

A real OSEP-style engagement starts with a scope document. Fill this in before Stage 1 and treat it as
binding. Everything here is a lab you own; this file keeps you honest and pins the versions that make the
brief reproducible.

## Authorisation

- [ ] Every host below is a VM I own, running on my own hardware.
- [ ] No host, IP, domain, or service in scope belongs to anyone else.
- [ ] The only "delivery" of the Stage-1 lure is me opening my own file (simulated phishing).

## In scope (your GOAD build — confirm from your pinned checkout)

| Role | Hostname | IP | Notes |
|------|----------|----|-------|
| Attacker VM (Kali) | | | your toolkit host |
| Forest A root DC | kingslanding | | sevenkingdoms.local |
| Forest A child DC | winterfell | | north.sevenkingdoms.local |
| Forest A member (MSSQL/IIS) | castelblack | | Phase-1 entry candidate |
| Forest B DC | meereen | | essos.local |
| Forest B member (MSSQL/IIS) | braavos | | |

(Hostnames follow GOAD v3. If your pinned checkout differs, correct them here.)

## Out of scope

- The internet, except an egress path you explicitly control for Stage 3.
- Any VM not listed above.

## Version pinning (reproducibility)

| Component | Version / tag | Recorded |
|-----------|---------------|----------|
| GOAD checkout commit (`git rev-parse HEAD`) | | |
| Hypervisor (VirtualBox / VMware / Proxmox) | | |
| Vagrant | | |
| Ansible | | |
| Kali / attacker VM | | |
| NetExec | | |
| Impacket | | |
| BloodHound CE + SharpHound | | |
| Rubeus / Certipy | | |
| C2 framework (name + version) | | |
| Pivot tool (Ligolo-ng / Chisel) | | |

## Objective

Reach Enterprise-Admin-equivalent control of **both** forests and retrieve FLAG 1–5, then produce the
engagement report with the per-phase blue-view matrix.

## Telemetry baseline enabled (so the blue view is real)

- [ ] Sysmon on all Windows hosts (config: ____________)
- [ ] AD audit subcategories on DCs (logon, account mgmt, DS access, Kerberos)
- [ ] Egress capture / proxy logging on the Stage-3 path (tool: ____________)
- [ ] Snapshot labelled `clean` taken on every VM post-provision

## Engagement log

Keep a running, timestamped log here (or alongside): each action, the state it moved you from/to, the
loot gained, and the telemetry it generated. Your report is only as good as this log.
