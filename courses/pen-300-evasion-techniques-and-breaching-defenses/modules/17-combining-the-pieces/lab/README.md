# Lab: Combining the Pieces (Capstone Engagement)

Course: PEN-300, Module 17. This is the capstone. It assembles the skills from Modules 02–16 into **one
staged engagement** against a multi-domain, two-forest Active Directory lab **you build on your own
hardware**. There is no OffSec lab machine and no third-party target here. You are the operator *and*,
in the setup, the "game master" who plants the objective flags on your own hosts.

This file is a **staged engagement brief**: it gives you the scenario, the setup, the network, and a set
of staged objectives with **measurable success conditions** — and **no solution**. The full worked attack
path, decision points and dead ends live in `../answers/README.md`. Try every stage before you open it.

> **Scope and ethics.** Every host is a VM you own, built from the public GOAD project. Nothing here
> targets a machine, IP, domain or service you do not own. The one phase that cannot be reproduced on
> your own hardware — real phishing *delivery* — is simulated (you open your own lure). Fill in
> `engagement/scope-and-roe.md` before you start and treat it as the real rules of engagement.

## Learning goal

Reach **Enterprise Admin across both forests** by chaining initial access → evasion → pivot → privilege
escalation → credential access → lateral movement → MSSQL abuse → domain compromise → trust/forest hop,
collecting the five objective flags along the way, **and** produce the per-phase "what the blue team saw"
matrix. A root with no narrative is a failed capstone.

## Requirements — be honest about resources

GOAD is heavy. Read this before you commit a weekend to a build that your laptop cannot hold.

| Build | VMs | RAM needed | Disk | Use when |
|-------|-----|-----------|------|----------|
| **GOAD (full)** | 5 (3 DCs + 2 member servers) | **~24 GB** free for guests | ~120 GB | You have a 32 GB+ host and want trusts + both forests |
| **GOAD-Light** | 2 | ~8 GB | ~60 GB | 16 GB host; single-domain subset, no forest hop |
| **Hand-built fallback** | 3 (DC + Win10 WS + Ubuntu web/MSSQL) | ~10 GB | ~80 GB | You cannot run GOAD at all; see "Fallback" below |

Host software (pin these — record exact versions in `engagement/scope-and-roe.md`):

- A hypervisor: **VirtualBox 7.0.x** *or* **VMware Workstation/Fusion 17.x** *or* Proxmox 8.x.
- **Vagrant 2.4.x** and **Ansible 2.16.x** (GOAD's provisioner). On Windows host, use WSL2 for Ansible.
- **Git**, Python 3.11+.
- An **attacker VM**: Kali Linux **2024.x** (or Parrot) with the Module-02–16 toolset installed
  (NetExec, Impacket, BloodHound CE, Rubeus, Certipy, a C2 of your choice, Ligolo-ng/Chisel).
- A **"victim" workstation VM you own** for the Phase-1 client-side simulation if your GOAD build's
  member hosts are servers only: Windows 10/11 with Microsoft Office (trial is fine) and Microsoft
  Defender on. GOAD already includes Windows member hosts; you may simulate the user logon on one of
  those instead.

> Pin GOAD itself to a specific commit. GOAD is updated frequently; a moving `main` will change host
> names, IPs and intended paths out from under this brief. In `engagement/scope-and-roe.md` record the
> exact `git rev-parse HEAD` of your GOAD checkout. This brief is written against **GOAD v3** topology
> (the `sevenkingdoms.local` / `north.sevenkingdoms.local` / `essos.local` layout). Verify your checkout
> matches before relying on hostnames below.

## Setup

1. **Clone and pin GOAD.**
   ```bash
   git clone https://github.com/Orange-Cyberdefense/GOAD.git
   cd GOAD
   git checkout <the-commit-you-pin>      # record this hash in scope-and-roe.md
   ```
2. **Build the lab** with your provider (example, VirtualBox):
   ```bash
   ./goad.sh -t install -l GOAD -p virtualbox       # -l GOAD-Light for the 2-VM build
   ```
   Follow GOAD's own README for provider prerequisites. Expect 1–3 hours and heavy disk/CPU use on first
   provision. Snapshot **every** VM the moment provisioning finishes and label the snapshot `clean`.
3. **Stand up your attacker VM** on the same host-only/NAT network GOAD created. Confirm you can reach
   the GOAD subnet and that the GOAD subnet cannot reach the internet except through a path you control
   (this makes the egress exercise meaningful).
4. **Plant the objective flags** (you are the game master for this step). From the attacker/host, run the
   provided scripts against your own GOAD hosts, authenticating with GOAD's documented default lab
   credentials:
   ```bash
   # Windows hosts (run from a Windows box or via WinRM/psexec with lab admin creds):
   #   copies scripts/place-flags.ps1 and executes it to drop flag-*.txt in the documented locations
   # Linux host:
   pwsh ./scripts/place-flags.ps1 -Manifest ./scripts/flags.manifest     # see the script header
   bash  ./scripts/place-flags.sh  ./scripts/flags.manifest
   ```
   The scripts and `flags.manifest` define five flags and where they go; read the manifest so you know
   what you are looking for later, but **do not read the flag contents now** — the point is to retrieve
   them through the chain.
5. **Baseline the blue view.** You cannot detect what you do not record. Turn on the telemetry you learned
   to read in earlier modules so each phase's "what the blue team saw" is real, not imagined: Sysmon on
   the Windows hosts (reuse your Module 06/12 configs), the four AD audit subcategories on the DCs,
   and packet capture or proxy logging on the egress path (reuse Module 08 tooling). Record what you
   enabled in your engagement log.

## Network

```
                        ┌───────────────────────────────────────────────┐
   you (Kali)           │                 GOAD lab (yours)              │
   attacker VM          │                                               │
      │                 │   FOREST A: sevenkingdoms.local               │
      │  host-only net  │     kingslanding  (DC, domain root)           │
      ├─────────────────┤     winterfell    (DC, child: north.*)        │
      │   10.x.x.0/24   │     castelblack   (member: MSSQL + IIS)       │
      │                 │                                               │
      │                 │   FOREST B: essos.local   (forest trust)      │
      │                 │     meereen       (DC)                        │
      │                 │     braavos       (member: MSSQL + IIS)       │
      │                 │                                               │
      │                 │   trusts: north.* ──child──► sevenkingdoms.*  │
      │                 │           sevenkingdoms.* ─forest─ essos.*     │
      └─────────────────┴───────────────────────────────────────────────┘

   Phase 1 entry point is a single member host; the DCs and the far forest are NOT
   directly reachable from your first foothold — you must pivot (Phase 3) to reach them.
```

(Exact hostnames/IPs come from your pinned GOAD checkout. Confirm them and fill them into
`engagement/scope-and-roe.md` before Stage 1.)

## Staged objectives

Each stage has a scenario and a **measurable success condition**. No solution is given. Stages are
ordered; a later stage assumes you reached the earlier state. Keep an engagement log — your report
depends on it.

### Stage 1 — Foothold via client-side execution (simulated delivery)

**Scenario.** A user in `sevenkingdoms.local` will open a document you crafted. Build a client-side lure
(Office macro, or HTA/JScript/LNK) whose payload gives you an interactive session as that user on a
member host. Because you own the environment, *you* play the user and open the lure on the target host.

**Success condition.** You have an interactive, unprivileged session as a domain user on a GOAD member
host, started by opening your lure — **and** you can point to the three telemetry events your own opening
generated (process-tree, file-write, egress). Record them. **FLAG 1** is readable by that user; retrieve
it.

### Stage 2 — Survive the host's defences

**Scenario.** Your foothold session runs where Defender and (if you enabled it) AppLocker/WDAC watch.
Make your tooling survivable and stage your post-ex toolkit without tripping on-write/on-exec scanning or
whitelisting.

**Success condition.** You can execute your post-exploitation tooling in memory on the foothold host with
**no** AV/EDR block event and **no** AppLocker 8004 deny for your actions — demonstrated by a clean run
*and* by showing the corresponding allow/quiet telemetry. If your host blocks a naive attempt, capture
that event too; the contrast is a report finding.

### Stage 3 — Reach the unreachable (egress + pivot)

**Scenario.** The DCs and the far forest are not reachable from your foothold's own interface, and the
foothold cannot open arbitrary outbound ports. Establish an egress channel over an allowed protocol and a
pivot that lets your attacker VM's tooling reach the internal GOAD segment through the foothold.

**Success condition.** From your attacker VM, you can enumerate (e.g. SMB/LDAP) a host that was
**unreachable before the pivot**, *through* the foothold, and you can state which protocol your egress
rode and why it blends. Provide the before/after reachability evidence.

### Stage 4 — Become SYSTEM and harvest, then map the domain

**Scenario.** Decide, using domain enumeration, whether you even need local SYSTEM — then, if you do, take
it on the foothold host and harvest whatever credential material is present. Either way, graph the domain
from a domain context.

**Success condition.** You hold at least one **reusable domain credential** (hash, key, ticket, or
cleartext) obtained on a host you compromised, **and** you have a BloodHound graph with a stated shortest
path from your current principal to Domain Admin in `sevenkingdoms.local`. **FLAG 2** sits on a host that
requires local SYSTEM to read; retrieve it. Note which credential store gave up the useful material and
whether Credential Guard / `RunAsPPL` changed your approach.

### Stage 5 — Lateral movement to a SQL host, and MSSQL abuse

**Scenario.** The path forward runs through one of the MSSQL member servers (`castelblack` or `braavos`).
Move to it using the credential form you actually hold, then abuse MSSQL (links, `xp_cmdshell`,
impersonation) to gain execution as the SQL service context.

**Success condition.** You have code execution as the SQL service account (or a context it can
impersonate) on a SQL host, reached by a lateral-movement primitive you can name and justify over the
alternatives. **FLAG 3** is readable only in that SQL service context; retrieve it. Record the
logon/ticket/service events your movement created.

### Stage 6 — Domain compromise

**Scenario.** Walk the BloodHound edge to domain dominance in `sevenkingdoms.local` (Kerberoast + crack,
ACL abuse, delegation, or AD CS — your choice, justify it), then use it to pull domain secrets.

**Success condition.** You can authenticate as (or `DCSync` as) a Domain Admin / the domain's `krbtgt` in
`sevenkingdoms.local`. **FLAG 4** sits in a DA-only location on a DC; retrieve it. State which edge you
chose, why, and the single loudest detection it generated.

### Stage 7 — Trust and forest compromise (final objective)

**Scenario.** From `sevenkingdoms.local` Domain Admin, hop the child trust to fully control the forest
root and then cross the forest trust into `essos.local`.

**Success condition.** You have privileged access (DA/EA-equivalent) in **both forests** — demonstrated by
authenticating to a DC in `essos.local` with privilege you only obtained via the trust hop. **FLAG 5**
lives on an `essos.local` DC; retrieve it. Document the trust direction/transitivity you used and the
forged-ticket or trust-key reasoning.

### Stage 8 — Report (the graded deliverable)

**Scenario.** Turn the whole run into an engagement report, as you would for a client.

**Success condition.** A report containing: the end-to-end attack path (all five flags, in order); a
decision point and at least one dead end per phase; a **phase → MITRE ATT&CK → telemetry → one breaking
control** matrix; and a prioritised remediation list. This is the artefact the capstone actually grades.

## Teardown / reset

- To reset between attempts without rebuilding: revert every GOAD VM to its `clean` snapshot, then
  re-run the flag-placement scripts (Setup step 4). `scripts/reset-lab.sh` wraps this for VirtualBox and
  reminds you to re-plant flags.
- To destroy the lab entirely: from the GOAD directory, `./goad.sh -t destroy -l GOAD -p <provider>`
  (or delete the VMs in your hypervisor). Remove the attacker VM separately.
- Delete any loot (hashes, tickets, flag copies) you exported to your attacker VM when you are done — good
  hygiene even in a lab you own.

## Provided files

```
lab/
  README.md                       (this brief)
  engagement/
    scope-and-roe.md              rules-of-engagement + version-pinning template you fill in first
  scripts/
    flags.manifest                the five flags and their intended locations (read; don't peek at values)
    place-flags.ps1               game-master: plants the Windows flags from the manifest (benign)
    place-flags.sh                game-master: plants the Linux flag from the manifest (benign)
    reset-lab.sh                  revert VirtualBox snapshots + reminder to re-plant flags
```

## Fallback: hand-built three-VM lab (if you cannot run GOAD)

If 24 GB (or even 8 GB for GOAD-Light) is out of reach, you can still practise the chain end-to-end on a
smaller, single-domain lab you build yourself. It loses the forest hop (Stage 7 becomes a stretch goal),
but keeps Stages 1–6:

- **DC**: Windows Server 2022 Eval, promote a single domain `corp.local`. Create a Kerberoastable service
  account (give it an SPN and a crackable password) and one over-privileged ACL on purpose.
- **Workstation**: Windows 10/11 with Office + Defender, domain-joined; a helpdesk user who is local admin.
- **Linux server**: Ubuntu 22.04 running a web app and **MSSQL 2019 for Linux** in Docker, service account
  reused from the domain.

Place the five flags with the same scripts (the manifest has a `corp.local` fallback section). Be honest
in your report about which stages you could and could not reproduce — that honesty is itself part of the
OSEP methodology.
