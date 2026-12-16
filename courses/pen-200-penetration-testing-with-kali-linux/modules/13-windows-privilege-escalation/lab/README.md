# Lab: Windows Privilege Escalation — from a low-priv shell to SYSTEM (local & legal only)

Course: PEN-200 (Penetration Testing with Kali Linux) · Module 13 · Level 200 (OSCP)

## Goal

You land on a Windows VM as the low-privilege user **`student`** — the kind of foothold Modules 06-12
give you. Your job is to **enumerate the box, find the misconfigurations an administrator left behind,
and escalate to `NT AUTHORITY\SYSTEM`**, proving it by reading the protected flag at
`C:\PrivEsc\flag.txt` (which `student` cannot read). You will reach SYSTEM by **several independent
paths** — that redundancy is the point: on the exam you want more than one way up.

Everything runs on **one local Windows VM you own**, deliberately misconfigured by `setup.ps1` (which you
run), plus your Kali attacker host. No third-party systems, ever.

## Requirements

- **A virtualization host** (VirtualBox 7.0.x recommended; VMware Workstation/Fusion also fine) with
  ~6 GB free RAM and ~50 GB disk.
- **Victim VM — Windows 10 Enterprise Evaluation (free, 90-day licence).** Two pinned options:
  - **Vagrant (reproducible):** use the provided `Vagrantfile` — `vagrant up` builds the
    `gusztavvargadr/windows-10` box (pinned `2302.0.2412`) and runs `setup.ps1` for you.
  - **Manual:** download the *Windows 10 Enterprise Evaluation* ISO (version **22H2**, build 19045) from
    Microsoft's Evaluation Center, install it, then run `setup.ps1` from an elevated PowerShell.
  - Windows 11 Enterprise Eval or Windows Server 2022 Eval also work; the service/registry/task misconfigs
    are identical. (Potato reliability varies by build — see Exercise 5's note.)
- **Attacker host — Kali.** A Kali VM on the same host-only network, or Kali in Docker/WSL with a
  reachable IP. You need `impacket-scripts` (`impacket-secretsdump`), `mingw-w64`
  (`x86_64-w64-mingw32-gcc`), `metasploit-framework` (`msfvenom`), `python3`, and `samba`/`smbclient` or
  `impacket-smbserver` for file transfer:
  `sudo apt-get install -y impacket-scripts mingw-w64 metasploit-framework smbclient python3`.
- **Tools to stage on the victim** (free; pin and record the SHA256 of each binary you download):
  - **winPEAS** — `winPEASx64.exe` from the PEASS-ng releases page. Pin to the release you download and
    note its version/hash; run it offline.
  - **accesschk.exe** and **Procmon** from Sysinternals (record the build you used).
  - **PowerUp.ps1** from PowerSploit (archived) — optional, pin to a specific commit.
  - **PrintSpoofer64.exe** and **GodPotato** release binaries (for Exercise 5), pinned by release/hash.
- **The lab files in this directory:** `setup.ps1`, `teardown.ps1`, `Vagrantfile`, and
  `vuln-src/reporter.c` + `vuln-src/hijack.c` (DLL-hijack exercise).

## Network setup

Put both VMs on a **host-only / internal network** with no bridge and no route to the internet or your
LAN. The victim must be reachable from Kali and vice-versa.

```
   Your virtualization host (VirtualBox / VMware)
   +-----------------------------------------------------------------------+
   |   Host-only network  192.168.56.0/24   (NO internet, NO LAN bridge)   |
   |                                                                       |
   |   +---------------------------+        +---------------------------+  |
   |   | ATTACKER (Kali)           |        | VICTIM (Windows 10 Eval)  |  |
   |   | 192.168.56.10             | -----> | 192.168.56.20             |  |
   |   |  impacket-smbserver share | stage  |  foothold user: student   |  |
   |   |  secretsdump, msfvenom,   | <----- |  services, tasks, hives,  |  |
   |   |  x86_64-w64-mingw32-gcc   | loot   |  C:\PrivEsc\flag.txt       |  |
   |   +---------------------------+        +---------------------------+  |
   |                                                                       |
   |   In scope: these two VMs ONLY.                                       |
   +-----------------------------------------------------------------------+
```

## Setup

1. **Build the victim.** Either `vagrant up` with the provided `Vagrantfile`, or install the eval ISO and
   then, from an **elevated PowerShell** on the victim:
   ```powershell
   Set-ExecutionPolicy -Scope Process Bypass -Force
   .\setup.ps1
   ```
   This creates the foothold user **`student` / `Student123!`** and introduces all the lab misconfigs.
2. **Log in (or log the setup output): note the protected objective** `C:\PrivEsc\flag.txt` and confirm,
   as `student`, that you **cannot** read it yet (`type C:\PrivEsc\flag.txt` → *Access is denied*).
3. **Stand up a transfer share on Kali** so you can move winPEAS/accesschk/payloads to the victim and loot
   back:
   ```bash
   mkdir -p ~/m13/share && cd ~/m13
   impacket-smbserver share ~/m13/share -smb2support     # victim: \\192.168.56.10\share
   ```
4. **Snapshot the victim now ("clean")** so you can reset between exercises:
   `vagrant snapshot save clean` (or your hypervisor's snapshot). Several exercises change ACLs/groups;
   reverting gives every path a fair, repeatable attempt.

> **Reproducibility / pinning.** Victim: Windows 10 Enterprise Eval **22H2 (build 19045)** or the pinned
> Vagrant box `2302.0.2412`. Record the exact winPEAS / accesschk / PrintSpoofer / GodPotato release
> versions and SHA256 hashes you download — tool behaviour and potato coverage are build-sensitive, and a
> reproducible run means recording what you ran.

## Exercises

Do them in order; each assumes the enumeration from Exercise 1. Work from a **`student`** context (log in
as `student`, or get a `student` shell). Every escalation here ends as SYSTEM or local admin — prove it
by reading `C:\PrivEsc\flag.txt` and by the `C:\Users\Public\proof_*.txt` marker your payload drops.
Record each finding, the exact command that exploited it, and the context you achieved, in a file
`privesc.md`. **Do not read `answers/` until you have attempted all six.**

### Exercise 1 — Enumerate and triage (manual + winPEAS)

As `student`, enumerate the box by hand (`whoami /all`, `systeminfo`, service and ACL queries with
`accesschk`), then run **winPEAS** and reconcile the two. Produce a **ranked list of real escalation
leads**, discarding winPEAS noise.

- **Success condition:** `privesc.md` lists **at least four distinct misconfigurations** (name the
  vulnerable service for the unquoted-path and weak-permission findings), records that `whoami /priv`
  shows a privilege relevant to escalation, and confirms `student` is denied read on
  `C:\PrivEsc\flag.txt`.

### Exercise 2 — Unquoted service path → SYSTEM

One service has an unquoted `ImagePath` with spaces and a writable intermediate directory. Identify it,
find the writable interception point, plant a service-safe payload there, and restart the service to
execute as SYSTEM.

- **Success condition:** you **name the vulnerable service**, `C:\Users\Public\proof_unquoted.txt`
  records that your payload ran as `nt authority\system`, and you can now `type C:\PrivEsc\flag.txt`
  successfully. Record the flag string in `privesc.md`.

### Exercise 3 — Weak service permissions → SYSTEM

A different service grants ordinary users `SERVICE_CHANGE_CONFIG`. Without touching any file on disk,
repoint its binary path at a command of your choosing and restart it so the command runs as SYSTEM.

- **Success condition:** you **name this service**, and your chosen command executes as SYSTEM (e.g. a
  `proof_svcperm.txt` marker, or `student` appears in the local Administrators group). State in
  `privesc.md` how this misconfig differs from Exercise 2's.

### Exercise 4 — AlwaysInstallElevated and a writable scheduled task → SYSTEM (two paths)

Confirm the `AlwaysInstallElevated` policy is set in **both** registry hives, build a malicious MSI on
Kali, and install it to run as SYSTEM. **Separately**, find the scheduled task that runs a
`student`-writable script as SYSTEM and abuse it.

- **Success condition:** **both** paths yield SYSTEM execution — the MSI drops/acts as SYSTEM (marker or
  group add) **and** the scheduled-task script runs your inert line as SYSTEM
  (`C:\Users\Public\proof_task.txt`). Note in `privesc.md` why `AlwaysInstallElevated` needs *both* hives
  set.

### Exercise 5 — Credential harvesting and token-privilege analysis

(a) Recover the **autologon plaintext password** from the Winlogon registry key and find the password in
the answer file. (b) Copy the readable **SAM + SYSTEM hive backups** to Kali and run
`impacket-secretsdump` to recover the local accounts' **NT hashes**. (c) From `whoami /priv`, identify
the token privilege that is a SYSTEM primitive, explain the **potato** technique, then attempt
`PrintSpoofer64.exe` and `GodPotato` and record which (if any) fires on your build.

- **Success condition:** `privesc.md` contains the recovered autologon username + password, the **NT hash
  of `labadmin`** from `secretsdump`, the name of the escalation-relevant privilege from `whoami /priv`
  with a two-sentence explanation of how the potato family abuses it, and your recorded result of trying
  each potato tool. *Note:* recovering the privilege/explanation and a working offline hash is the
  guaranteed outcome; whether a specific potato detonates is build-dependent and either result is a valid
  finding.

### Exercise 6 — Capstone: DLL hijack → SYSTEM, then the defender switch

A program run as SYSTEM by a scheduled task loads `hijackme.dll` **by name** from a `student`-writable
directory. Compile `vuln-src/reporter.c` and `vuln-src/hijack.c` on Kali with `mingw`, stage
`reporter.exe` into the target directory, plant your `hijackme.dll`, and let the task fire so your DLL
runs as SYSTEM. Then switch hats: for **every** path you used in Exercises 2-6, write the **fix** and the
**detection signal** (event IDs / audit query).

- **Success condition:** `C:\Users\Public\proof_dll.txt` shows your DLL executed as SYSTEM and you can
  read `C:\PrivEsc\flag.txt` via this path; and `privesc.md` ends with a **hardening + detection table**
  covering the unquoted path, weak service permissions, AlwaysInstallElevated, the scheduled task, the
  credential exposures, and the DLL hijack (fix + at least one detection signal each).

## Teardown

- **Preferred:** revert the victim to the `clean` snapshot — `vagrant snapshot restore clean`, or your
  hypervisor's snapshot restore. This is the surest reset.
- **Best-effort removal** (if you did not snapshot): run `teardown.ps1` from an elevated PowerShell on the
  victim — it deletes the services, tasks, users, directories, and registry changes this lab introduced.
- **On Kali:** stop the SMB server (Ctrl-C) and remove `~/m13` (it holds recovered hives and hashes —
  treat as sensitive and delete).
- When finished, `vagrant destroy -f` (or delete the VM). Nothing in this lab should outlive the exercise.
