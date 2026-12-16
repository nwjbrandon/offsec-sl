# Exam control panel & rules of engagement (fill this in first)

This is the mock-exam control panel. Fill it in before you start the clock and treat it as binding. Every
host is a lab you own; this file keeps you honest, pins the versions that make the challenge reproducible,
and holds your scoreboard and clock.

## Authorisation

- [ ] Every host below is a VM I own, running on my own hardware.
- [ ] No host, IP, domain, or service in scope belongs to anyone else.
- [ ] The only "delivery" of the initial-access lure is me opening my own file (simulated phishing).
- [ ] I have run `harden-lab.ps1 -Profile Challenge` on every Windows host (defences are ON).

## Clock and pass line (set BEFORE you start)

| Setting | Value |
|---------|-------|
| Time box for hacking (e.g. two ~10 h days) | |
| Separate reporting window (recommended ≤ 24 h) | |
| Cost ceiling per lead (recommended 90 min) | |
| Pass line (recommended 80 / 100 + complete report) | |
| Start time (hacking) | |
| HARD-STOP time (clock − 4 h, if at/over pass line) | |
| Stop time (clock = 0) | |

## In scope (your GOAD build — confirm from your pinned checkout)

| Role | Hostname | IP | Notes |
|------|----------|----|-------|
| Attacker VM (Kali) | | | your toolkit host |
| Forest A root DC | kingslanding | | sevenkingdoms.local — FLAG 5 |
| Forest A child DC | winterfell | | north.sevenkingdoms.local — FLAG 4 |
| Forest A member (MSSQL/IIS) | castelblack | | entry candidate — FLAG 1/2/3 |
| Forest B DC | meereen | | essos.local — FLAG 6 |
| Forest B member (MSSQL/IIS) | braavos | | |

(Hostnames follow GOAD v3. If your pinned checkout differs, correct them here. Flag-to-host mapping is
indicative — `scripts/flags.manifest` is authoritative.)

## Out of scope

- The internet, except the 443/53 egress path you explicitly control for the pivot objective.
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
| Sysmon config (hash) | | |
| `harden-lab.ps1` profile used | Challenge | |

## Enabled defences (confirm each is ON before you start)

- [ ] Microsoft Defender real-time + cloud protection
- [ ] ASR baseline in **block** mode (incl. Office-child-process, LSASS credential-stealing)
- [ ] AppLocker in **enforce** mode (EXE / Script / MSI / DLL)
- [ ] PowerShell Constrained Language Mode on the foothold host
- [ ] `RunAsPPL` (LSA protection) + Credential Guard where supported
- [ ] Host-firewall outbound baseline (arbitrary egress blocked; 443/53 via controlled path only)
- [ ] Telemetry baseline: Sysmon, AD audit subcategories, PowerShell script-block logging, egress capture
- [ ] Snapshot labelled `hardened` taken on every VM

## Scoreboard

| Flag | Pts | Claimed? | Time claimed | Proof screenshot filename | Host | Access used |
|------|----:|:--------:|--------------|---------------------------|------|-------------|
| FLAG 1 `foothold.proof` | 10 | ☐ | | | | |
| FLAG 2 `system.proof` | 10 | ☐ | | | | |
| FLAG 3 `sql.proof` | 20 | ☐ | | | | |
| FLAG 4 `da.proof` | 25 | ☐ | | | | |
| FLAG 5 `root.proof` | 15 | ☐ | | | | |
| FLAG 6 `essos.proof` | 20 | ☐ | | | | |
| Report | +10 | ☐ | | | | |
| **Total** | **/110** | | | | | |

## Loot ledger (keep current — it is how you reset to a known good state)

| Credential / access | Form (hash/ticket/key/cleartext/session) | Where obtained | Works on | OPSEC debt left |
|---------------------|------------------------------------------|----------------|----------|-----------------|
| | | | | |

## Engagement log

Keep a running, timestamped log here (or alongside): each action, the state it moved you from/to, the loot
gained, the telemetry it generated, and — for the methodology debrief — any lead you shelved on the cost
ceiling and any rabbit hole you caught yourself in. Your report and your score are only as good as this log.
