# Active Incident Containment

Course: IR-200, Module 09 · Level 200 (OSIR)

> Official description: *Isolate and neutralize detected threats using isolation techniques and
> containment strategies.*

Modules 06 and 07 taught you to **confirm and scope** an incident and to **acquire and preserve**
its evidence. Module 08 taught you to run it as a **case**. This module is the hinge of the whole
response: the moment you stop *watching* the adversary and start *acting* against them. Containment
is the set of actions that **stops the incident from getting worse** — halting spread, cutting the
adversary's access, and limiting damage — *without* yet trying to fully remove them (that is
Eradication, Module 10) and *without* destroying the evidence you just worked to preserve.

Containment is where incident response stops being an analytical exercise and becomes a series of
irreversible, high-pressure decisions with real trade-offs: act too slowly and the adversary
exfiltrates more data or detonates ransomware; act too bluntly and you destroy volatile evidence,
take critical business systems offline, or tip off the adversary into a destructive response. The
skill this module builds is **choosing the right containment action, against the right asset, in
the right order, for the right reason** — and being able to justify it.

## Learning objectives

By the end of this module you should be able to:

1. Distinguish **short-term** from **long-term** containment and choose the right mix for an active
   incident, using criteria (NIST SP 800-61r2 §3.3.1) such as evidence preservation, service
   availability, resource needs, and effectiveness.
2. Apply the core containment techniques — **network isolation/segmentation, host quarantine,
   account disablement and credential reset, and blocking IOCs** at the perimeter and DNS — to the
   correct assets at the correct scope.
3. **Preserve evidence while containing**: choose containment actions (e.g. EDR network isolation
   over power-off) that stop the adversary without destroying volatile data, and sequence evidence
   capture correctly in the order of volatility.
4. **Avoid tipping off the adversary**: recognise which containment/eradication actions warn a live
   adversary and defer them until scope is confirmed and evidence is captured.
5. Sequence a multi-step containment plan and document the **decision trade-offs** so the actions
   are auditable and defensible to management and legal.

## Background

### Where containment sits

NIST SP 800-61r2 places **Containment, Eradication, and Recovery** as the third phase of the
incident response lifecycle, after *Detection and Analysis* and before *Post-Incident Activity*.
Containment comes *first* within that phase for a reason: you cannot safely eradicate what you have
not first boxed in, and you cannot box it in until detection and analysis have told you what and
where it is.

```
  Preparation ──► Detection & Analysis ──► Containment ─► Eradication ─► Recovery ──► Post-Incident
                  (Modules 06-08)          (THIS MODULE)   (Module 10)   (Module 10)   (Module 12)
                                            |  stop the bleeding, preserve evidence,
                                            |  do NOT yet remove or rebuild
```

Containment is **not** eradication. Containment *limits* the incident (isolate the host, cut the
C2); eradication *removes* the threat (delete the malware, close the vulnerability, rebuild the
host). Blurring the two is the single most common and most damaging mistake in this phase, because
eradication actions are usually destructive to evidence and visible to the adversary.

### Short-term vs long-term containment

NIST frames containment on two time horizons; a real incident uses both.

| | Short-term containment | Long-term containment |
|---|---|---|
| **Goal** | Stop active harm *right now* | Keep systems safely in production until clean rebuilds are ready |
| **Horizon** | Seconds to hours | Hours to days/weeks |
| **Nature** | Fast, often disruptive, sometimes temporary | Deliberate, durable, planned change |
| **Examples** | EDR host isolation, disable an account, firewall-block the C2 IP, DNS-sinkhole the C2 domain, pull a cable | Full credential/KRBTGT reset, tighten network segmentation, temporary firewall/ACL rules, enhanced monitoring, apply a stop-gap patch |
| **Reversible?** | Usually (and intentionally so) | Often permanent policy change |

The trap is doing only one. Short-term containment alone leaves the door open once the temporary
block is lifted; long-term containment alone is too slow to stop an adversary who is exfiltrating
data *now*. A good plan does short-term first to stop the bleeding, then layers long-term measures
to hold the line while Recovery builds clean systems.

### Choosing a containment strategy (the decision criteria)

NIST SP 800-61r2 lists the criteria for *"an appropriate containment strategy"*. Memorise them —
they are exactly what you must weigh and document for every containment decision:

1. **Potential damage to, and theft of, resources** — how bad is it if you do nothing longer?
2. **Need for evidence preservation** — will the action destroy volatile/disk evidence?
3. **Service availability** — what business impact does the action cause (e.g. isolating a DC)?
4. **Time and resources needed** to implement the action.
5. **Effectiveness** of the action (partial vs full containment).
6. **Duration** of the solution (emergency workaround vs permanent fix).

These criteria frequently *conflict*. Speed vs evidence; containment vs availability; thoroughness
vs tipping off the adversary. The art of this phase is resolving those conflicts explicitly rather
than by reflex.

### The containment layers

Think of containment as acting on three planes. A strong plan touches all three because an
adversary who holds credentials and a foothold can route around a block on any single plane.

```
  NETWORK plane     isolate/quarantine host · block C2 IP at perimeter · DNS-sinkhole C2 domain ·
                    tighten segmentation / egress filtering
  IDENTITY plane    disable compromised accounts · reset credentials · revoke sessions & Kerberos
                    tickets · remove rogue/attacker-created accounts (disable now; delete in Recovery)
  HOST plane        EDR network-isolation (keeps host live) · suspend (not kill) the malicious
                    process if required · take a forensic snapshot — NOT reimage (that is Recovery)
```

## Technique walkthroughs

> The commands below are illustrative of what each action *is*. In the lab you do not run these
> against live systems; you **decide and sequence** them and a grader validates your plan. That is
> deliberate — the hard part of containment is judgement, not syntax.

### 1. Network isolation vs power-off — preserving evidence while containing

The defining containment decision for a compromised host is *how* to take it off the network. The
naive instinct — "pull the plug / shut it down" — is almost always wrong for an active intrusion
under legal hold.

- **Power-off / hard shutdown** severs the network *and* destroys all volatile evidence: the
  contents of RAM, running processes, network connections, injected modules, and often the only
  copy of decryption keys or in-memory-only malware. It can also trigger shutdown-time anti-forensic
  or destructive routines.
- **EDR host network-isolation (quarantine)** severs the host's network at the agent level —
  cutting C2 and lateral movement — while **keeping the host powered and under management**. The
  adversary's live access is gone; RAM is intact. This is the containment action that *preserves*
  evidence.

This is why the correct sequence for a live host is: **isolate at the network layer first** (stop
the exfil in seconds), **then capture volatile memory** (the host is still running), then image the
disk. You get both: containment *and* evidence.

```bash
# Illustrative: isolate a host from the EDR management console (vendor-specific)
#   CrowdStrike:  Host management -> Network contain
#   Defender XDR: Device page    -> Isolate device
#   Velociraptor: Client -> Quarantine
# Then capture volatile memory while the host is still live:
winpmem_mini_x64.exe wkstn-14.mem.raw           # Windows RAM image
# ...then image the disk for full forensics (order of volatility: RAM before disk)
```

**Order of volatility** (RFC 3227) is the rule: collect the most perishable evidence first — CPU
registers/cache, RAM, network state, running processes — before disk, then archival media. In
containment terms: never let a containment action destroy a more-volatile source before you have
captured it.

### 2. Blocking IOCs at the perimeter and DNS

Isolating the two hosts you *found* does not stop a foothold you have not found yet from beaconing
out. Blocking the adversary's **indicators** at shared choke points contains the whole environment,
not just known-bad hosts.

- **Perimeter firewall**: deny egress to the C2 IP/port. Scope it to the **indicator only** — a
  blanket "block all outbound internet" is a self-inflicted outage on a business-critical estate and
  is rarely justified.
- **DNS sinkhole**: point the C2 domain at a controlled address on your internal resolvers, so any
  host resolving it is both contained *and* revealed (sinkhole hits are a free detection of hosts
  you missed).

```bash
# Illustrative firewall egress deny (scoped to the C2 indicator, not all egress)
#   deny ip any host 203.0.113.45           # perimeter ACL
# DNS sinkhole on the internal resolver (BIND RPZ fragment)
#   telemetry-sync-cdn.net  CNAME  sinkhole.northwind.local.
```

Discipline matters here: an IOC block list must contain **adversary-owned indicators only**. Never
block your own resolvers, management plane, victim-host internal IPs, or known-good destinations —
doing so causes outages and, in a credential-theft case, can lock *you* out of the very systems you
need to respond from.

### 3. Account disablement and credential reset — containing the identity

In a credential-theft/lateral-movement incident, the host is only half the problem; the adversary's
real asset is the **identity** they stole or created. Containing the network foothold without
containing the identity lets them walk back in from anywhere.

- **Disable** every compromised account immediately (short-term): the phishing victim whose session
  ran the implant, any service account whose cached credentials were dumped, and any
  attacker-*created* account (a rogue local admin). *Disable*, do not *delete*, during containment —
  deletion is destructive to evidence and is a Recovery task.
- **Reset credentials and revoke live access** (long-term): reset passwords, and critically
  **revoke active sessions and Kerberos tickets (TGTs)** — a password reset alone does not evict an
  adversary holding a valid ticket. For a fully compromised domain, this escalates to a **double
  KRBTGT reset**.

```bash
# Illustrative (run from an admin workstation, not from a suspect host)
Disable-ADAccount -Identity svc_backup                       # short-term: stop the account now
Set-ADAccountPassword -Identity svc_backup -Reset            # long-term: rotate the credential
# revoke the stolen ticket's usefulness
Get-ADUser svc_backup | Set-ADUser -Replace @{ 'msDS-UserTicketExpiration' = 0 }  # concept: force TGT re-issue
```

Scope discipline again: disable the **compromised** accounts, not the on-call admin whose approved
maintenance logons happen to look busy in the logs.

### 4. Network segmentation (longer-term containment)

Where isolating individual hosts is the scalpel, segmentation is the tourniquet for a spreading
incident: move affected systems behind tighter ACLs/VLANs, or cut east-west traffic between
segments, so a foothold cannot pivot even if it survives. This is long-term containment — it is a
deliberate, often temporary, architecture change that holds the line while Recovery rebuilds. Use it
when host-by-host isolation cannot keep up with the spread, balancing it against the service
availability criterion.

### 5. Avoiding tipping off the adversary

A live adversary watches their own access. Several otherwise-reasonable actions **warn** them and
can provoke a destructive response (wiping logs, detonating ransomware, burning to a backup
foothold):

- **Cleaning up on a live box** — deleting the malware, removing the scheduled task/run-key
  persistence, killing the implant process — is *eradication*, not containment. It both destroys
  evidence and tells the adversary you are onto them. Defer it to Recovery, after evidence capture
  and scope confirmation.
- **Resetting a credential the adversary is actively using in an interactive session** can prompt an
  immediate reaction; this is why you typically **isolate the host first** (removing their live
  interactive access) and then kill the identity.
- Noisy, broad blocks can signal the scale of your response.

The resolution is sequencing and scope: contain quietly and decisively at the network/identity
layer, capture evidence, confirm scope — and leave the visible cleanup to a coordinated eradication
once you are ready to evict everywhere at once.

### Putting it together — a canonical containment sequence

For an active credential-theft + lateral-movement + exfiltration incident, a defensible order is:

```
1. ISOLATE compromised hosts (EDR network-quarantine)   stop C2/exfil now; host stays live
2. CAPTURE volatile memory (RAM) on those hosts          host still powered -> RAM intact
3. BLOCK the C2 IP at the perimeter (scoped)             contain hosts you have not found
4. SINKHOLE the C2 domain on internal DNS                contain + reveal missed hosts
5. DISABLE compromised accounts                          cut the stolen/created identities
6. IMAGE disks of the compromised hosts                  order of volatility: after RAM
7. PRESERVE perimeter/DNS/DC/EDR logs to the case        before rotation ages them out
8. RESET credentials + revoke tickets/sessions           durable identity containment
9. ENHANCE monitoring on the affected segment/accounts   hold the line into Recovery
   (eradication — reimage, delete malware, remove persistence — is Module 10, NOT now)
```

Steps 1–5 and 8 are containment; 2, 6, 7 are evidence preservation interleaved so nothing destroys
a more-volatile source first. The order encodes the module's core judgements: isolate before you
power off anything (you never do), capture volatile before disk, disable before full reset, and
defer all eradication.

## Tools reference

| Tool / mechanism | Role in containment | One-line example |
|---|---|---|
| EDR host isolation (CrowdStrike/Defender/Velociraptor) | Network-quarantine a host, keep it live | Console → *Network contain* / *Isolate device* |
| `winpmem` / `AVML` / `LiME` | Volatile memory acquisition (Win/Linux) | `winpmem_mini_x64.exe host.mem.raw` |
| Perimeter firewall / ACL | Scoped egress deny to C2 | `deny ip any host 203.0.113.45` |
| DNS RPZ / sinkhole (BIND, Infoblox) | Redirect C2 domain to a controlled host | `evil.example  CNAME sinkhole.local.` |
| Active Directory PowerShell module | Disable account, reset creds, revoke tickets | `Disable-ADAccount -Identity svc_backup` |
| VLAN/ACL change, NAC | Longer-term segmentation | move host to a quarantine VLAN |
| `dd` / FTK Imager / `ewfacquire` | Forensic disk image (after RAM) | `ewfacquire /dev/sdb` |

## Common pitfalls

- **Powering off / pulling the plug on a live host.** Destroys RAM and in-memory-only evidence, may
  trigger destructive routines. Use network isolation instead, then capture memory.
- **Confusing containment with eradication.** Deleting malware, removing persistence, or reimaging
  during containment destroys evidence and tips off the adversary. Those are Recovery-phase actions.
- **Over-broad blunt instruments.** "Block all internet" or "isolate every host" when the two
  compromised hosts and one C2 indicator are known — needless business outage, and it fails the
  *service availability* criterion.
- **Blocking your own infrastructure.** Putting internal resolvers, the management plane, victim-host
  internal IPs, or known-good domains on the block list causes self-inflicted outages.
- **Mis-scoping the compromise.** Isolating a false-positive host, or missing an attacker-created
  account, or chasing a *failed* logon as if it were a breach. Containment is only as good as the
  scope from Module 06.
- **Password reset without ticket/session revocation.** The adversary keeps a valid Kerberos TGT and
  stays in. Reset *and* revoke.
- **Acting from a suspect host.** Running your containment commands from a box the adversary may be
  watching. Use a known-clean admin workstation / jump host.
- **No documented trade-off.** Unrecorded containment decisions cannot be defended to management,
  legal, or a post-mortem. Write down why you chose each action and scope.

## Detection and mitigation

IR-200 is a *defensive* course, so this section is about making containment work and verifying it —
not attacking.

- **Verify containment actually held.** After isolation and blocks, confirm the C2 beacon has
  stopped (no more flows to the C2 IP), the sinkhole is catching stragglers, and the disabled
  accounts show failed logons rather than successes. Containment you did not verify is a hope, not a
  control.
- **Pre-build the capability (Preparation).** Containment speed depends on things you set up *before*
  the incident: EDR with one-click isolation, a tested emergency firewall/DNS change process, break-
  glass admin accounts on a clean jump host, a documented account-disable/credential-reset runbook,
  and a current asset inventory with criticality ratings so you can scope at 3 a.m.
- **Watch for adversary reaction post-containment.** Sinkhole hits reveal missed hosts; a spike in
  failed logons for the disabled accounts shows the adversary trying to reconnect; new/unexpected
  outbound destinations may be a fallback C2.
- **Feed containment back into detection.** Every IOC you block becomes a detection rule; every
  attacker technique you contained (LSASS access, rogue local-admin creation, SMB lateral movement)
  should have an alert so the next instance is caught earlier.

## Key takeaways

- Containment **stops the incident getting worse**; it is not eradication and must not destroy
  evidence or prematurely warn the adversary.
- Use **short-term** containment to stop active harm fast, then **long-term** containment to hold the
  line while Recovery builds clean systems. Weigh NIST's six strategy criteria explicitly.
- Contain across the **network, identity, and host** planes — an adversary with credentials routes
  around a single-plane block.
- Prefer **network isolation over power-off**; it contains *and* preserves RAM. Then collect in
  **order of volatility**.
- **Scope precisely** (right hosts, right accounts, right indicators) and **sequence deliberately**
  (isolate → capture → block → disable → image → preserve → reset → monitor), and **document the
  trade-offs** so the plan is auditable.

## Further reading

- NIST SP 800-61r2, *Computer Security Incident Handling Guide*, §3.3 (Containment, Eradication, and
  Recovery) and §3.3.1 (Choosing a Containment Strategy).
- NIST SP 800-86, *Guide to Integrating Forensic Techniques into Incident Response* (order of
  volatility, acquisition).
- IETF RFC 3227, *Guidelines for Evidence Collection and Archiving* (order of volatility).
- SANS, *Incident Handler's Handbook* (PICERL: the Containment step).
- MITRE ATT&CK techniques referenced by the lab telemetry: T1566.001, T1204.002, T1059.001,
  T1071.001, T1003.001, T1021.002, T1570, T1136.001 (rogue account), T1560.001, T1041.
- MITRE D3FEND countermeasures: Network Isolation, Credential Eviction, DNS Denylisting.
