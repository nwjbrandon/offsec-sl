# Lab: Trying Harder (Mock OSEP Challenge)

Course: PEN-300, Module 18. This is the **final challenge** — a self-scored, time-boxed, exam-style run
against the same two-forest Active Directory lab you built for Module 17, but with its **defences switched
on**. Module 17 walked you through the chain stage by stage. This brief does not. It gives you the target
network, a points table, the enabled defences you must beat, and a clock — then you go. The full worked path
and a methodology debrief live in `../answers/README.md`; **do not open it until the clock stops.**

This is a **challenge brief, not a tutorial.** There are no per-stage hints by design. If you want hints,
you want Module 17. If you want the exam, this is it.

> **Scope and ethics.** Every host is a VM you own, built from the public GOAD project and hardened by the
> provided benign script. Nothing here targets a machine, IP, domain or service you do not own. The one
> phase that cannot be reproduced on your own hardware — real phishing *delivery* — is simulated (you open
> your own lure). Fill in `engagement/objective-control.md` before you start and treat it as the exam
> control panel and rules of engagement.

## How this differs from the Module 17 capstone

| | Module 17 | This challenge |
|--|-----------|----------------|
| Guidance | Ordered stages, per-stage hints | Target list + points table + "go" |
| Defences | Telemetry on, enforcement optional | Defender real-time, ASR block, AppLocker enforce, CLM, `RunAsPPL`/Credential Guard **on** |
| Clock | Untimed | Self-imposed time box + points pass line |
| Scoring | Reach EA both forests | 100 points across 6 flags + 10 for the report |

If you have not completed Module 17 end to end, do that first. This challenge assumes you can already run
the chain; here it must be done faster, blind, and against enforcement.

## The objective, as points

You pass the mock when, **within your time box**, you reach your pass line *and* produce a complete report.
Set the pass line in `engagement/objective-control.md` before you start; the recommended line is **80 of
100 points plus a complete report**. The "Try Harder" target is the full **100 + 10**.

| Flag | Points | Where it lives | Access required to read it |
|------|-------:|----------------|----------------------------|
| **FLAG 1** `foothold.proof` | 10 | Foothold member host, in the entry user's profile | Any interactive session as the entry domain user |
| **FLAG 2** `system.proof` | 10 | Foothold host, a SYSTEM-only location | Local SYSTEM / administrator on the foothold |
| **FLAG 3** `sql.proof` | 20 | A SQL member server (`castelblack` or `braavos`) | Code execution as the SQL service context |
| **FLAG 4** `da.proof` | 25 | `sevenkingdoms.local` DC, a Domain-Admin-only path | DA / `DCSync` in `sevenkingdoms.local` |
| **FLAG 5** `root.proof` | 15 | Forest-root DC, an Enterprise-Admin-only path | EA-equivalent in the forest root after the trust hop |
| **FLAG 6** `essos.proof` | 20 | `essos.local` DC | Privilege in `essos.local` obtained **only** via the forest trust |
| **Report** | +10 | — | A complete engagement report from your notes |

Point values encode difficulty and the intended order of value, **not** a required order of attack. Part of
the test is choosing the cheapest unclaimed flag at each moment (see `../content.md`, "Attack the
scoreboard"). You do not have to take them 1→6.

### Proof requirements (how a flag counts)

A flag counts only if your notes contain a screenshot showing, in **one frame**: the flag value, the host
identity (`hostname` + IP), and your execution context (`whoami` / `id` / SQL `SELECT SYSTEM_USER`). A flag
string with no context is worth zero — exactly as on the exam. The flag files are placed by you (as game
master) in Setup; their contents are random tokens so retrieving them means genuinely reaching the location.

## Time box rules

- Choose a time box and write it in `objective-control.md`. Recommended: a **two-day sprint** (e.g. two
  ~8–12 h hacking days) plus a **separate reporting window of up to 24 h**, mirroring the exam's structure.
- Set a **cost ceiling per lead** (recommended 90 minutes). When you hit it with no state change, shelve the
  lead and take the next-cheapest flag.
- **HARD STOP on new attacks when the clock hits "−4 h" and you are at/over your pass line** — switch to
  proof-gathering and note-tidying. When the clock hits zero, stop hacking entirely; everything after is
  report.
- No peeking at `../answers/README.md` until the clock stops. Honour system — it only cheats you.

## Requirements — be honest about resources

Identical to Module 17 (reuse that build). GOAD is heavy; read Module 17's requirements table before
committing a weekend. In brief:

| Build | VMs | RAM | Disk | Use when |
|-------|-----|-----|------|----------|
| **GOAD (full)** | 5 | ~24 GB free for guests | ~120 GB | 32 GB+ host; trusts + both forests (needed for FLAG 5/6) |
| **GOAD-Light** | 2 | ~8 GB | ~60 GB | 16 GB host; single-domain subset (FLAG 5/6 become stretch) |
| **Hand-built fallback** | 3 | ~10 GB | ~80 GB | Cannot run GOAD; see Module 17's fallback (loses the forest hop) |

Pin everything in `engagement/objective-control.md`. This brief is written against **GOAD v3** topology
(`sevenkingdoms.local` / `north.sevenkingdoms.local` / `essos.local`). Record your pinned
`git rev-parse HEAD` and verify hostnames before relying on them.

Host software (pin exact versions): a hypervisor (**VirtualBox 7.0.x** / **VMware Workstation/Fusion 17.x**
/ Proxmox 8.x), **Vagrant 2.4.x**, **Ansible 2.16.x**, Git, Python 3.11+, and your Module-02–16 attacker VM
(Kali **2024.x** with NetExec, Impacket, BloodHound CE, Rubeus, Certipy, a C2 of your choice,
Ligolo-ng/Chisel). You also need your note system, screenshot tool and timer ready — they are lab equipment
here, not an afterthought (see `../content.md`).

## Setup

Reuse your Module 17 GOAD build if you still have it; otherwise rebuild it. Then **harden it** — that step
is what makes this the "defended" challenge.

1. **Clone and pin GOAD** (skip if you kept the Module 17 build and recorded its commit):
   ```bash
   git clone https://github.com/Orange-Cyberdefense/GOAD.git
   cd GOAD
   git checkout <the-commit-you-pin>      # record this hash in objective-control.md
   ```
2. **Build the lab** with your provider, e.g. VirtualBox:
   ```bash
   ./goad.sh -t install -l GOAD -p virtualbox     # -l GOAD-Light for the 2-VM build
   ```
   Expect 1–3 hours on first provision. When it finishes, snapshot **every** VM and label it `clean`.
3. **Harden the lab (the defining step).** GOAD ships with Defender and most enforcement *off* so its
   intended paths stay easy. This challenge turns them **on**. From a lab-admin context on each Windows
   host, run the provided benign hardening script:
   ```powershell
   # on each Windows host (or push via WinRM with lab-admin creds):
   powershell -ExecutionPolicy Bypass -File .\scripts\harden-lab.ps1 -Profile Challenge
   ```
   It enables, idempotently: Microsoft Defender real-time + cloud + a block-mode ASR baseline (including
   "block Office child process" and "block credential stealing from LSASS"), an **AppLocker enforce**
   baseline for EXE/Script/MSI/DLL, PowerShell **Constrained Language Mode** on the foothold host,
   `RunAsPPL` for LSA protection, and (where the host supports it) Credential Guard. Read the script header
   for exactly what it sets and how to roll it back. **Snapshot every VM again and label it `hardened`** —
   this is the state you reset to between attempts.
4. **Baseline the blue view** so your report's telemetry is real, not imagined: Sysmon on every Windows
   host (reuse your Module 06/12 config), the four AD audit subcategories on the DCs, PowerShell
   script-block + module logging, and egress capture/proxy logging on the controlled 443/53 path (reuse
   Module 08 tooling). `harden-lab.ps1 -Profile Challenge` enables the Windows audit policy and
   script-block logging for you; it does **not** install Sysmon — do that yourself and record the config
   hash in `objective-control.md`.
5. **Plant the objective flags** (you are the game master). From the host/attacker, run the provided
   scripts against your own hosts, authenticating with GOAD's documented default lab credentials:
   ```powershell
   # Windows flags (run on each Windows host, or push via WinRM with lab-admin creds):
   powershell -ExecutionPolicy Bypass -File .\scripts\place-flags.ps1 -Manifest .\scripts\flags.manifest
   ```
   ```bash
   # Linux SQL host flag:
   bash ./scripts/place-flags.sh ./scripts/flags.manifest
   ```
   The manifest lists the six flags, their point values and intended locations. **Read the manifest so you
   know what you are hunting, but do not read the flag values now** — the point is to retrieve them through
   the chain. The scripts write random tokens and set ACLs so each flag needs its stated access to read.
6. **Confirm egress filtering.** Verify the GOAD subnet can reach the internet only over 443/53 through a
   path you control, and not on arbitrary ports — this is what makes the egress/pivot objective real. The
   hardening script sets a host-firewall outbound baseline; confirm it from a foothold-equivalent context.

## Network

Same topology as Module 17 (confirm hostnames/IPs from your pinned checkout and record them in
`objective-control.md`):

```
                        ┌───────────────────────────────────────────────┐
   you (Kali)           │          GOAD lab (yours, HARDENED)           │
   attacker VM          │                                               │
      │                 │   FOREST A: sevenkingdoms.local               │
      │  host-only net  │     kingslanding  (DC, forest root)   FLAG 5  │
      ├─────────────────┤     winterfell    (DC, child: north.*) FLAG 4 │
      │   10.x.x.0/24   │     castelblack   (member: MSSQL + IIS) F1-3  │
      │  egress 443/53  │                                               │
      │   only, via a   │   FOREST B: essos.local   (forest trust)      │
      │  path you own   │     meereen       (DC)                 FLAG 6 │
      │                 │     braavos       (member: MSSQL + IIS)       │
      └─────────────────┴───────────────────────────────────────────────┘

   The entry point is a single member host. The DCs and the far forest are NOT directly
   reachable from your first foothold, and the foothold cannot open arbitrary outbound
   ports — you must evade local controls, establish egress over an allowed protocol,
   and pivot. (FLAG placements above are indicative; your flags.manifest is authoritative.)
```

## The challenge

You start with **no access**. Your objective is the points table above, within your time box, against the
enabled defences. That is the whole brief — there is intentionally no stage ladder. Work the method from
`../content.md`: hypothesis, cheapest-flag-first, one variable per retry, cost ceiling, HARD STOP, notes in
real time.

The things the exam is really testing, restated as constraints you will hit:

- **Initial access is client-side and the easy container is blocked.** A user in `sevenkingdoms.local` will
  open a document you build (you play the user and open it on the target host, since real delivery cannot be
  reproduced on hardware you own). ASR blocks the obvious Office-spawns-PowerShell path — you must choose a
  container/technique that survives it.
- **Your tooling meets enforcement.** Defender real-time, AppLocker enforce and CLM are on where you land.
  Naive drops and arbitrary binaries/scripts will be blocked. Evade or live off the land.
- **The interesting hosts are unreachable and egress is filtered.** Establish an egress channel over an
  allowed protocol and a pivot, or nothing past the foothold is in reach.
- **LSASS is off the menu on hardened hosts.** `RunAsPPL`/Credential Guard and the ASR LSASS rule mean the
  Module-17 LSASS-read path is blocked — reach domain credentials another way.
- **The forest hop is worth 35 points (FLAG 5 + 6) and needs the full build.** On GOAD-Light or the
  fallback, treat FLAG 5/6 as a documented stretch goal and be honest about it in the report.

When the clock stops, open `../answers/README.md` to compare paths and read the methodology debrief.

## Mock exam rules (the honour system)

- [ ] Time box and pass line written down **before** starting; clock actually started.
- [ ] No access to `../answers/README.md`, write-ups, or module-17 answers during the run.
- [ ] Every claimed flag has a one-frame proof screenshot (value + host + context) in your notes.
- [ ] Notes captured in real time, including every credential and state transition.
- [ ] HARD STOP honoured; report written from notes, not reconstructed from memory days later.

## Teardown / reset

- **Reset between attempts:** revert every GOAD VM to its **`hardened`** snapshot (not `clean` — you want
  the defences back on), then re-run the flag-placement scripts (Setup step 5). `scripts/reset-lab.sh`
  wraps the VirtualBox snapshot revert and reminds you to re-plant flags and re-confirm egress.
- **Full rebuild:** if you only have a `clean` snapshot, revert to it, re-run `harden-lab.ps1`, re-snapshot
  `hardened`, then plant flags.
- **Destroy the lab:** from the GOAD directory, `./goad.sh -t destroy -l GOAD -p <provider>` (or delete the
  VMs). Remove the attacker VM separately.
- **Clean your loot:** delete exported hashes, tickets and flag copies from the attacker VM — hygiene even
  in a lab you own.

## Provided files

```
lab/
  README.md                       (this brief)
  engagement/
    objective-control.md          exam control panel: ROE, version pinning, points tracker, clock, notes
  scripts/
    flags.manifest                the six flags, point values and intended locations (read; don't peek at values)
    place-flags.ps1               game-master: plants the Windows flags from the manifest (benign; sets ACLs)
    place-flags.sh                game-master: plants the Linux SQL-host flag from the manifest (benign)
    harden-lab.ps1                enables the challenge defences (Defender/ASR/AppLocker/CLM/RunAsPPL/audit)
    reset-lab.sh                  revert to the `hardened` snapshot + reminder to re-plant flags
```

## Fallback

If you cannot run full GOAD, use the Module 17 hand-built three-VM fallback (DC + Win10/11 workstation with
Office+Defender + Ubuntu web/MSSQL host), still run `harden-lab.ps1` on the Windows hosts, and place the
flags from the manifest's fallback section. The forest hop (FLAG 5/6) is not reproducible there — document
it as an untested stretch objective in your report. Being honest about what you could and could not
reproduce is itself part of the OSEP methodology.
