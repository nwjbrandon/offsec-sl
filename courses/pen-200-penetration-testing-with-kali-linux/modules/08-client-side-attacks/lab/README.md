# Lab: Client-Side Attacks — from a user click to a callback (local & legal only)

Course: PEN-200 (Penetration Testing with Kali Linux) · Module 08 · Level 200 (OSCP)

## Goal

Run the full client-side chain — **recon → craft → deliver → execute → call back** — against a
**local Windows victim VM you own**, using **inert marker payloads** (write a text file, pop
`calc.exe`, make one HTTP beacon). You will fingerprint the victim from its own request, build a macro,
an HTA, and a malicious shortcut, confirm each executes and drops a marker/flag on the victim, and then
**switch to the defender's seat** and identify the telemetry each one produced. No real malware, no
third-party targets, no email to anyone.

> **Legal / safety boundary.** Everything here happens on two machines you control on an **isolated
> host-only network**. You never send a payload to a person, a mailbox, or any system you do not own.
> Payloads only write a marker file and launch the calculator. Treat the lab files as live code: keep
> them inside the VM, and tear down when done.

## Requirements

- **A virtualization host** (VirtualBox 7.0.x recommended; VMware Workstation/Fusion also fine) with
  ~6 GB free RAM and ~40 GB disk.
- **Victim VM — Windows 10 Enterprise Evaluation (free, 90-day).** Two pinned options:
  - **Manual:** download the *Windows 10 Enterprise Evaluation* ISO from Microsoft's Evaluation Center
    and install (version **22H2**, build 19045). No licence needed for 90 days.
  - **Vagrant (reproducible):** `gusztavvargadr/windows-10` box, pinned:
    ```bash
    vagrant init gusztavvargadr/windows-10 --box-version 2302.0.2412
    vagrant up
    ```
  - Microsoft Office is **optional**. If you do not have a licence, install **LibreOffice 24.8** on the
    victim and use the Basic substitute — the macro exercise works fully without Office.
- **Attacker host — Kali.** Either a Kali VM on the same host-only network, or Kali in Docker/WSL with a
  reachable IP. You need `python3`, `nc`/`ncat`, and `impacket` (`sudo apt-get install -y python3 ncat
  impacket-scripts` or use the `kalilinux/kali-rolling:latest` image and `apt-get install` inside).
- **Sysinternals Sysmon** (free) to install on the victim for telemetry; and a text editor on your host
  for your deliverable, `clientside.md`.

## Network setup

Put both VMs on a **host-only / internal network** (VirtualBox: "Host-Only Adapter", e.g.
`192.168.56.0/24`). Give the attacker a fixed IP and note the victim's. The victim must be able to
reach the attacker; nothing in this lab needs internet access once the VMs are built.

```
   Your virtualization host  (VirtualBox / VMware)
   +-----------------------------------------------------------------------+
   |   Host-only network  192.168.56.0/24   (NO internet, NO LAN bridge)   |
   |                                                                       |
   |   +---------------------------+        +---------------------------+  |
   |   | ATTACKER  (Kali)          |        | VICTIM  (Windows 10 Eval) |  |
   |   | 192.168.56.10             |        | 192.168.56.20             |  |
   |   |  python3 http.server /    | <----- |  Edge / Office / LibreO.  |  |
   |   |  web-bug handler (:8000)  |  beacon|  mshta.exe, explorer.exe  |  |
   |   |  impacket-smbserver       | <----- |  + Sysmon (telemetry)     |  |
   |   |  nc -lvnp 4444            |        |  marker: C:\Users\Public\ |  |
   |   +---------------------------+        +---------------------------+  |
   |                                                                       |
   |   In scope: these two VMs ONLY. No bridged adapter. No real email.    |
   +-----------------------------------------------------------------------+
```

## Setup

1. Build both VMs and place them on the host-only network. Confirm reachability:
   - On the victim (PowerShell): `Test-NetConnection 192.168.56.10 -Port 8000` (after Step 2 it should
     succeed).
   - On the attacker: note your IP with `ip a` — use it everywhere the walkthroughs say
     `192.168.56.10`.
2. On the **victim**, install telemetry so you can play defender afterwards:
   - Download **Sysmon** (Sysinternals) and a config baseline, then from an elevated prompt:
     `sysmon.exe -accepteula -i sysmonconfig.xml`
   - Enable command-line auditing so Event 4688 includes the command line: `gpedit.msc` →
     *Computer Config → Admin Templates → System → Audit Process Creation → "Include command line" =
     Enabled*, and enable *Audit Process Creation* under Advanced Audit Policy.
3. On the **attacker**, create a working directory and (for Exercise 4) an SMB share directory:
   ```bash
   mkdir -p ~/m08/share && cd ~/m08
   ```
4. Snapshot the **victim VM now** ("clean") so you can reset after each exercise and compare telemetry
   against a known-good baseline.

> **Reproducibility / pinning.** Victim: Windows 10 Enterprise Eval **22H2 (build 19045)** or the
> pinned Vagrant box version above. LibreOffice **24.8**. Attacker: `kalilinux/kali-rolling` — a rolling
> tag; for an exact run record the image digest with
> `docker image inspect --format '{{index .RepoDigests 0}}' kalilinux/kali-rolling:latest` and pin it.

## Exercises

Do them in order; each builds on the last, and the capstone chains them. Record every marker/flag — and
the exact action that produced it — in `clientside.md`. Each payload is an **inert marker** (writes
`C:\Users\Public\pwned_marker.txt` and pops `calc.exe`); the "flag" is the string your payload writes.
Do not read `answers/` until you have attempted all six. "Success condition" is how you know you are
done.

### Exercise 1 — Recon: fingerprint the victim from a web bug

Stand up a request-logging HTTP listener on the attacker (the web-bug handler from `content.md`). From
the victim's browser, visit the beacon URL (simulating a user who opened a tracked email/page). Read the
logged request and identify the victim's OS family, bitness, and browser **without scanning the VM**.

- **Success condition:** `clientside.md` records the captured `User-Agent` string and your reading of it
  (OS = Windows 10 / NT 10.0, x64, browser + version), plus one sentence on which payload format that
  recon makes you choose first and why.

### Exercise 2 — Craft and fire an Office/LibreOffice macro

Build the inert macro document (Word `.docm` if you have Office; otherwise the LibreOffice Basic
substitute bound to the document-open event). Copy it **locally** onto the victim (no Mark-of-the-Web)
and open it, enabling content/macros. Confirm the marker is written and `calc.exe` launches.

- **Success condition:** `C:\Users\Public\pwned_marker.txt` exists on the victim and contains your
  `FLAG-CLIENT-MACRO` string; a calculator window appeared. `clientside.md` names the auto-exec entry
  point you used (`AutoOpen`/`Document_Open`/`Workbook_Open` or the LibreOffice event) and records the
  marker contents.

### Exercise 3 — Mark-of-the-Web: watch the macro get blocked

Reset the victim to the clean snapshot. This time, mark the same `.docm` as internet-sourced before
opening it (apply MotW: on the victim PowerShell,
`Add-Content -Path .\payload.docm -Stream Zone.Identifier -Value "[ZoneTransfer]`n ZoneId=3"`, or
download it over your attacker HTTP server so the zone is set). Open it and observe the difference.

- **Success condition:** `clientside.md` records that with MotW present Office shows the red "SECURITY
  RISK — blocked" banner with **no "Enable Content" button**, the marker is **not** written, and your
  one-line explanation of which control (macros-from-internet-blocked + MotW) stopped it. This proves
  you understand the modern mitigation, not just the attack.

### Exercise 4 — HTA and a malicious shortcut

Build the `report.hta` (served from the attacker) **and** the `Invoice.pdf.lnk` shortcut (from
`content.md`). On the victim, run the HTA via `mshta` (browse to `http://192.168.56.10/report.hta` and
choose Open) and separately double-click the shortcut. Confirm each independently writes its marker and
pops calc.

- **Success condition:** the marker file on the victim shows a `FLAG-CLIENT-HTA` run (from the HTA) and
  a `FLAG-CLIENT-LNK` run (from the shortcut) — append mode or two runs are fine. `clientside.md`
  records the process that ran each (`mshta.exe` vs. `cmd.exe`/`powershell.exe` from the `.lnk`) and why
  HTA escapes the browser sandbox.

### Exercise 5 — Confirm the callback

Add the HTTP beacon line to your macro **and** HTA (GET to `http://192.168.56.10:8000/cb?host=...`).
Re-run them against the victim and watch your attacker's request log. Confirm the beacon arrives, then
describe how you would swap the inert beacon for a real reverse shell to a `nc -lvnp 4444` listener
(explain only — keep the lab inert).

- **Success condition:** the attacker HTTP log shows a request from the victim's IP carrying the
  `host=` parameter with the victim's computer name. `clientside.md` records the log line and a two-line
  note on the real-world reverse-shell swap (which process connects out, to which listener).

### Exercise 6 — Capstone: recon-driven delivery + defender switch

Reset to the clean snapshot. Acting only on Exercise 1's recon, choose and deliver **one** payload end
to end so the marker is dropped and the beacon fires. Then **switch to the defender's seat**: open the
victim's Sysmon/Security logs and identify the telemetry your attack produced. Finally, name one control
that would have stopped it and (conceptually) where you'd enable it.

- **Success condition:** `clientside.md` contains (a) your recon-based payload choice with justification,
  (b) proof of execution (marker + beacon log line), and (c) the **detection evidence**: the specific
  parent→child process tree (e.g. `WINWORD.EXE`/`mshta.exe` → `calc.exe`/`powershell.exe`) with the
  **event IDs** that captured it (Sysmon Event ID 1 and/or Security 4688, plus Event ID 3 for the
  beacon and 11 for the marker file), and one named mitigation (a specific ASR rule, macro policy, or
  attachment block) mapped to the stage it breaks.

## Teardown

1. On the victim: delete the payloads and marker, uninstall Sysmon if you wish:
   ```powershell
   Remove-Item C:\Users\Public\pwned_marker.txt -ErrorAction SilentlyContinue
   Remove-Item $env:USERPROFILE\Desktop\Invoice.pdf.lnk -ErrorAction SilentlyContinue
   sysmon.exe -u    # optional
   ```
2. On the attacker: stop the listeners (`Ctrl-C` the HTTP server, the SMB server, and `nc`), then remove
   the working dir: `rm -rf ~/m08`.
3. **Revert the victim VM to the clean snapshot** (fastest, guarantees no payload residue), or power off
   and delete the VMs entirely if you are finished with the module. Never keep live payload files on a
   host connected to a real network.
