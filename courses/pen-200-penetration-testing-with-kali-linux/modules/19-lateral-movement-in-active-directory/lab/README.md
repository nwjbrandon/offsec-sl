# Lab: Lateral Movement in Active Directory — from a foothold to a Domain Admin / DC flag (local & legal only)

Course: PEN-200 (Penetration Testing with Kali Linux) · Module 19 · Level 200 (OSCP)

## Goal

Module 18 handed you **one credential**: the cleartext of a low-privilege domain user, `jadams`. You
start as that user from Kali. Your job is to run the **lateral-movement loop** — move to a second host
using that credential and a remote-execution protocol, **loot** it for the next credential (an NT hash),
**pass-the-hash** to escalate, use **overpass-the-hash / pass-the-ticket** to move with Kerberos, and
finish by reaching **domain dominance**: perform **DCSync** against the DC to dump the `krbtgt` and Domain
Admin hashes. You prove progress by reading three planted flags:

- `FLAG_FILES01` — on the member server `FILES01`, readable only by a local admin there.
- `FLAG_DA` — on `FILES01`, readable only after you hold a Domain-Admin-level token.
- `FLAG_DC` — on the domain controller `DC01`, retrievable only after you own the domain.

Everything runs on a **local Active Directory lab you build and own** — a Windows Server DC and a Windows
Server member, deliberately configured with the reused-credential and session mistakes real domains have,
by a `setup.ps1` you run yourself. No third-party systems, ever.

## Requirements

- **A virtualization host** (VirtualBox 7.0.x recommended; VMware also fine) with ~16 GB free RAM and
  ~120 GB disk (two Windows Server VMs + Kali).
- **Two Windows Server 2022 Evaluation VMs** (free, 180-day licence; no key). Two pinned options:
  - **Vagrant (reproducible):** use the `Vagrantfile` recipe below with the `gusztavvargadr/windows-server`
    box pinned to **`2402.0.2404`**. `vagrant up` builds both VMs and provisions them.
  - **Manual:** download the *Windows Server 2022 Evaluation* ISO (build **20348**, 21H2) from Microsoft's
    Evaluation Center, install twice, then run `provision-dc.ps1` on the first and `provision-member.ps1`
    on the second (both provided inline below).
- **Attacker host — Kali** on the same host-only network. Install the tooling used throughout:
  ```bash
  sudo apt-get install -y impacket-scripts evil-winrm netexec python3 ntpdate
  ```
  (`netexec` is the maintained CrackMapExec successor; `crackmapexec` is an acceptable substitute.)
  **Mimikatz** is staged on the Windows side for the on-host exercises — download a pinned release
  (**2.2.0-20220919**) and record its SHA256; run it only inside this lab.
- **The lab files in this directory:** this `README.md`, plus the `Vagrantfile`, `provision-dc.ps1`, and
  `provision-member.ps1` you create from the inline listings below (kept short on purpose). Record the box
  version and Mimikatz hash you used in a `lab-notes.md`.

### Honest note on reproducing an AD lab locally

A full domain is heavier than a single-VM lab. If building two Windows Server VMs is impractical on your
host, two freely licensed substitutes exercise the **identical techniques**:

- **GOAD (Game of Active Directory)** — Orange Cyberdefense's vulnerable-by-design multi-DC lab. Heavier
  (3+ VMs) but the PtH/PtT/DCSync paths are the same; use the "GOAD-Light" profile to fit smaller hosts.
- **A Samba AD DC + a Windows member** — a Linux Samba AD domain controller is lighter and supports
  `secretsdump`/PtH against the member, though some Windows-specific telemetry and Credential Guard
  behaviour won't be present.

This lab is written for the two-VM Windows recipe below because it reproduces the exam's shape most
faithfully; the exercises' success conditions are worded so they also hold on GOAD.

## Network setup

Put all three machines on a **host-only / internal network** with no bridge and no route to the internet
or your LAN. `DC01` is the DNS server for the domain; point Kali's resolver (or `/etc/hosts`) at it so
Kerberos names resolve.

```
   Your virtualization host (VirtualBox / VMware)
   +----------------------------------------------------------------------------------+
   |   Host-only network  192.168.57.0/24   (NO internet, NO LAN bridge)              |
   |                                                                                  |
   |   +-------------------+     +---------------------+     +----------------------+ |
   |   | ATTACKER (Kali)   |     | DC01 (Srv 2022)     |     | FILES01 (Srv 2022)   | |
   |   | 192.168.57.5      |     | 192.168.57.10       |     | 192.168.57.20        | |
   |   | impacket, nxc,    |---->| corp.local DC + DNS |<--->| member server        | |
   |   | evil-winrm        |     | DA: dadmin          |     | local admin reuse,   | |
   |   |                   |---->| FLAG_DC             |     | DA session in LSASS  | |
   |   +-------------------+     +---------------------+     | FLAG_FILES01,FLAG_DA | |
   |          foothold: corp.local\jadams (cleartext from Module 18)                  | |
   |   In scope: these three machines ONLY.                                           | |
   +----------------------------------------------------------------------------------+
```

## Setup

The provisioning scripts create: domain `corp.local`; a Domain Admin `dadmin`; a low-priv foothold user
`jadams` whose password is `Autumn2026!`; the **reused local Administrator password** on `FILES01`
(matching the one recoverable from its SAM); a **Domain Admin logon session left in LSASS** on `FILES01`
(a scheduled task logs `dadmin` on at boot, simulating the admin who RDP'd in); and the three flags.
Windows Defender real-time protection is disabled by the scripts **inside the lab only** so the on-host
credential-dump exercises are about technique, not evasion.

1. **Create the three files** in this directory from the listings at the bottom of this README:
   `Vagrantfile`, `provision-dc.ps1`, `provision-member.ps1`.
2. **Build the lab.** `vagrant up` (builds `DC01` then `FILES01`, promotes the DC, joins the member, runs
   the provisioning). First run downloads the box (~9 GB). *Or* install the two eval ISOs manually and run
   the matching provision script from an elevated PowerShell on each.
3. **Snapshot both VMs now ("clean")** — `vagrant snapshot save clean`. DCSync and PtH change state; a
   clean snapshot gives every exercise a fair, repeatable start.
4. **Point Kali at the DC for DNS** and sync your clock (Kerberos needs both):
   ```bash
   echo "192.168.57.10 dc01.corp.local corp.local" | sudo tee -a /etc/hosts
   echo "192.168.57.20 files01.corp.local"          | sudo tee -a /etc/hosts
   sudo ntpdate 192.168.57.10      # or: sudo rdate -n 192.168.57.10
   ```
5. **Confirm your foothold and only your foothold.** As `jadams` you can authenticate to the domain but
   are *not* a domain admin and *cannot* yet read any flag:
   ```bash
   netexec smb 192.168.57.10 -u jadams -p 'Autumn2026!'      # [+] auth, but no (Pwn3d!)
   ```

> **Reproducibility / pinning.** Box `gusztavvargadr/windows-server` **2402.0.2404** (Windows Server 2022
> Eval, build 20348). Record the Mimikatz release (**2.2.0-20220919**) and its SHA256 in `lab-notes.md`.
> Tool behaviour (and Defender signatures) are build-sensitive — a reproducible run means recording what
> you ran.

## Exercises

Do them in order; each hop feeds the next, mirroring a real engagement. Work from Kali as `jadams` to
start. Record every credential you recover, the exact command that worked, and the context you achieved,
in a file `movement.md`. **Do not read `answers/` until you have attempted all six.**

### Exercise 1 — Find where your credential is admin (enumerate + spray)

You hold `jadams` / `Autumn2026!`. Before choosing a protocol, find *where* this credential has local
admin and which remote-exec services are reachable. Spray the credential across the subnet with NetExec
over SMB and WinRM, and note where you see `(Pwn3d!)`.

- **Success condition:** `movement.md` names the host where `jadams` is a **local admin** (expect
  `FILES01`), lists which of ports **445 / 5985 / 135** are open on it, and confirms `jadams` is **not**
  admin on `DC01`.

### Exercise 2 — First hop: remote execution and the FILES01 flag

Using `jadams`'s cleartext, get code execution on `FILES01` with **at least two different protocols**
(e.g. `wmiexec` *and* `evil-winrm`, or `psexec`). Note the difference in the context you land in
(SYSTEM vs. the user) and the artifacts each leaves. Read the first flag.

- **Success condition:** you retrieve **`FLAG_FILES01`** (planted at `C:\Flags\FLAG_FILES01.txt`) via a
  remote shell, and `movement.md` records, for each of the two protocols you used, the command, the
  resulting `whoami`, and one artifact it creates (a service, a WMI event, a WinRM session).

### Exercise 3 — Loot FILES01 and Pass-the-Hash

From your admin context on `FILES01`, dump the **SAM database** to recover the local
`Administrator` **NT hash** (`secretsdump` or `nxc --sam`). Then demonstrate **pass-the-hash**: use that
hash — with **no password** — to get a fresh admin shell on `FILES01` (and confirm, by spraying the hash,
whether the same local admin password is reused anywhere else on the subnet).

- **Success condition:** `movement.md` contains the local `Administrator` **NT hash**, and you obtain a
  shell on `FILES01` authenticated **by hash only** (`-hashes :<nt>` or `evil-winrm -H`). State in
  `movement.md` *why* NTLM lets the hash stand in for the password.

### Exercise 4 — Harvest a live session: capture the Domain Admin

A Domain Admin session is resident in LSASS on `FILES01`. From a **SYSTEM** context there (use a protocol
that gives SYSTEM, or escalate), dump logged-on credentials to recover **`dadmin`**'s secret (NT hash,
and/or cleartext/ticket). Use the recovered DA identity to read the DA-only flag.

- **Success condition:** `movement.md` contains `dadmin`'s **NT hash** (and any ticket/cleartext you
  recovered), and you retrieve **`FLAG_DA`** (`C:\Flags\FLAG_DA.txt`, readable only by a domain admin)
  using the `dadmin` credential — not `jadams` and not the local Administrator.

### Exercise 5 — Move with Kerberos: Overpass-the-Hash / Pass-the-Ticket

Repeat the move to `FILES01` (or to `DC01`) **using Kerberos instead of NTLM**. Convert `dadmin`'s NT
hash into a TGT (`getTGT` → `.ccache`, or Mimikatz `sekurlsa::pth`), then authenticate with the ticket
(`-k -no-pass`, or inject and `winrs`). Target the host by its **FQDN**, not its IP.

- **Success condition:** `klist` (or the Impacket output) shows a **TGT for `dadmin`**, and you get a
  shell or run a command on a target **authenticated by ticket** (`-k -no-pass`), with no password or
  hash passed to that final command. Record in `movement.md` why this had to target `files01.corp.local`
  rather than the IP.

### Exercise 6 — Capstone: domain dominance via DCSync, then the defender switch

Using `dadmin` (by hash, ticket, or cleartext — your choice from Exercises 4-5), perform **DCSync**
against `DC01` to replicate secrets *without logging on to the DC*: dump the **`krbtgt`** hash and the
full domain hash set (`secretsdump -just-dc`). Then use your domain-level control to retrieve the final
flag from the DC. Finally, switch hats: for every hop in Exercises 2-6, write the **detection signal** and
the **mitigation**.

- **Success condition:** `movement.md` contains the **`krbtgt`** NT hash and at least the Domain Admin
  hashes from a `-just-dc` dump; you retrieve **`FLAG_DC`** (`C:\Flags\FLAG_DC.txt` on `DC01`); and
  `movement.md` ends with a **detection + mitigation table** covering remote exec (PsExec/WMI/WinRM),
  pass-the-hash, overpass/PtT, the LSASS harvest, and DCSync (at least one event ID / telemetry source and
  one fix for each). State what holding the `krbtgt` hash would additionally enable (Golden Ticket) and
  why that is domain-wide persistence.

## Teardown

- **Preferred:** revert both VMs to the `clean` snapshot — `vagrant snapshot restore clean`. Surest reset;
  DCSync and PtH leave the directory and local SAM changed.
- **Best-effort removal** (if you did not snapshot): `vagrant destroy -f` and rebuild. The provisioning is
  idempotent enough to re-run, but a destroy/rebuild is the clean path for a domain.
- **On Kali:** delete any `.ccache` files, dumped hashes, and `movement.md` loot you no longer need — they
  contain domain secrets; treat them as sensitive. Remove the `/etc/hosts` lines you added.
- When finished, `vagrant destroy -f` (or delete the VMs). Nothing in this lab should outlive the exercise,
  and the deliberately reused credentials must never touch a real network.

---

## Setup file listings

Create these three files in this directory. They are intentionally minimal; read them before you run them.

### `Vagrantfile`

```ruby
# Reproducible local AD lab for PEN-200 Module 19 (Lateral Movement).
# Two Windows Server 2022 Evaluation VMs on a host-only network: a DC and a member.
# LOCAL VMs you own; deliberately weakened (reused local-admin password, DA session in LSASS,
# Defender disabled in-lab). Snapshot after `up`; destroy when done.
Vagrant.configure("2") do |config|
  config.vm.box         = "gusztavvargadr/windows-server"
  config.vm.box_version = "2402.0.2404"            # pin; record the exact version used

  config.vm.define "dc01" do |dc|
    dc.vm.hostname = "DC01"
    dc.vm.network "private_network", ip: "192.168.57.10"
    dc.vm.provider "virtualbox" do |vb| vb.name="pen200-m19-dc01"; vb.memory=4096; vb.cpus=2; vb.gui=true end
    dc.vm.provision "file", source: "provision-dc.ps1", destination: "C:\\lab\\provision-dc.ps1"
    dc.vm.provision "shell", privileged: true,
      inline: "powershell -ExecutionPolicy Bypass -File C:\\lab\\provision-dc.ps1"
  end

  config.vm.define "files01" do |m|
    m.vm.hostname = "FILES01"
    m.vm.network "private_network", ip: "192.168.57.20"
    m.vm.provider "virtualbox" do |vb| vb.name="pen200-m19-files01"; vb.memory=4096; vb.cpus=2; vb.gui=true end
    m.vm.provision "file", source: "provision-member.ps1", destination: "C:\\lab\\provision-member.ps1"
    m.vm.provision "shell", privileged: true,
      inline: "powershell -ExecutionPolicy Bypass -File C:\\lab\\provision-member.ps1"
  end
end
```

### `provision-dc.ps1`

```powershell
# Promote DC01 to a domain controller for corp.local, create users, set DNS, drop the DC flag.
# Run elevated. Reboots to complete promotion; Vagrant re-runs it as needed (idempotent checks).
$ErrorActionPreference = "Stop"
Set-MpPreference -DisableRealtimeMonitoring $true  # IN-LAB ONLY

if (-not (Get-WindowsFeature AD-Domain-Services).Installed) {
  Install-WindowsFeature AD-Domain-Services -IncludeManagementTools
}
if (-not (Get-Service NTDS -ErrorAction SilentlyContinue)) {
  $sm = ConvertTo-SecureString "P@ssw0rd-DSRM!" -AsPlainText -Force
  Install-ADDSForest -DomainName "corp.local" -DomainNetbiosName "CORP" `
    -SafeModeAdministratorPassword $sm -InstallDns -Force -NoRebootOnCompletion:$false
  return  # reboots; subsequent run continues below
}

Import-Module ActiveDirectory
$pw = ConvertTo-SecureString "Autumn2026!" -AsPlainText -Force
if (-not (Get-ADUser -Filter "SamAccountName -eq 'jadams'")) {
  New-ADUser -Name "Jane Adams" -SamAccountName "jadams" -AccountPassword $pw -Enabled $true `
    -PasswordNeverExpires $true
}
$dapw = ConvertTo-SecureString "D0mAdm!nSecret2026" -AsPlainText -Force
if (-not (Get-ADUser -Filter "SamAccountName -eq 'dadmin'")) {
  New-ADUser -Name "Domain Admin Bob" -SamAccountName "dadmin" -AccountPassword $dapw -Enabled $true `
    -PasswordNeverExpires $true
  Add-ADGroupMember -Identity "Domain Admins" -Members dadmin
}
New-Item -ItemType Directory -Path C:\Flags -Force | Out-Null
"FLAG_DC{domain-dominance-via-dcsync}" | Out-File C:\Flags\FLAG_DC.txt -Encoding ascii
$acl = Get-Acl C:\Flags\FLAG_DC.txt   # DA-only by default on the DC; leave inheritance
```

### `provision-member.ps1`

```powershell
# Join FILES01 to corp.local, reuse the local Administrator password, seed a DA logon session
# into LSASS, and drop the two member flags. Run elevated.
$ErrorActionPreference = "Stop"
Set-MpPreference -DisableRealtimeMonitoring $true  # IN-LAB ONLY

# Point DNS at the DC and join the domain (retry until the DC is up).
Get-DnsClientServerAddress | Out-Null
Set-DnsClientServerAddress -InterfaceAlias (Get-NetAdapter | ?{$_.Status -eq 'Up'})[0].Name `
  -ServerAddresses 192.168.57.10
if ((Get-WmiObject Win32_ComputerSystem).PartOfDomain -eq $false) {
  $cred = New-Object System.Management.Automation.PSCredential("CORP\dadmin",
    (ConvertTo-SecureString "D0mAdm!nSecret2026" -AsPlainText -Force))
  Add-Computer -DomainName "corp.local" -Credential $cred -Restart -Force
  return
}

# Reused local Administrator password (the LAPS problem): same hash recoverable from SAM.
$lp = ConvertTo-SecureString "L0calAdm!nReused" -AsPlainText -Force
Set-LocalUser -Name "Administrator" -Password $lp
Enable-LocalUser -Name "Administrator"

# Seed a Domain Admin session in LSASS: a scheduled task logs dadmin on at startup (RunLevel Highest).
$act = New-ScheduledTaskAction -Execute "cmd.exe" -Argument "/c whoami > C:\da-session.txt & timeout 999999"
$pr  = New-ScheduledTaskPrincipal -UserId "CORP\dadmin" -LogonType Password -RunLevel Highest
$tr  = New-ScheduledTaskTrigger -AtStartup
Register-ScheduledTask -TaskName "DASession" -Action $act -Trigger $tr -Principal $pr `
  -Password "D0mAdm!nSecret2026" -Force
Start-ScheduledTask -TaskName "DASession"

# Flags: FILES01 (local-admin only) and DA-only.
New-Item -ItemType Directory -Path C:\Flags -Force | Out-Null
"FLAG_FILES01{first-hop-remote-exec}" | Out-File C:\Flags\FLAG_FILES01.txt -Encoding ascii
"FLAG_DA{captured-the-domain-admin}"  | Out-File C:\Flags\FLAG_DA.txt -Encoding ascii
icacls C:\Flags\FLAG_DA.txt /inheritance:r /grant "CORP\Domain Admins:(R)" "BUILTIN\Administrators:(F)"
```
