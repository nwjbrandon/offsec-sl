# Answers: Windows Server-Side Attacks (detection)

Course: SOC-200, Module 03. Worked solutions for every exercise in `../lab/README.md`, against the
**shipped deterministic samples** (`../lab/samples/`). Commands are shown for `jq`, PowerShell and
plain `grep/awk` so you can use whatever you have. All timestamps are UTC, as stored in the samples.

> If you regenerated the samples with a modified `Generate-Telemetry.py`, your values will differ — the
> *method* is what matters. The numbers below match the shipped, unmodified samples.

**One-line ground truth (the whole incident):**
`203.0.113.66` sprayed SMB (09:05, failed), brute-forced RDP on `Administrator` on `WIN-SRV01`
(09:15–09:19, **38** attempts) and **succeeded at 09:19:52**; separately `WIN-WEB01` was web-shelled via
`t3mp.aspx` (10:02–10:04) and `WIN-SRV01`'s `AcmeSyncSvc` was exploited (crash 10:30 → rogue `cmd` →
`SysUpdate` service 10:31).

---

## Exercise 1 — Know your telemetry

| File | Channel | Record types present | Pivot fields | Records |
|------|---------|----------------------|--------------|---------|
| `security.csv` | Security | 4625 (48), 4624 (5), 4672 (1), 4776 (8) | `TimeCreated, EventID, TargetUserName, LogonType, IpAddress, Status, SubStatus, AuthenticationPackageName, LogonId` | 62 rows |
| `system.csv` | System | 7036, 7031, 1000, 7045 | `TimeCreated, EventID, Provider, ServiceName, Message` | 5 rows |
| `sysmon.jsonl` | Sysmon | EventID 1, 3, 11 | `UtcTime, EventID, Computer, Image, ParentImage, CommandLine, TargetFilename, DestinationIp, User` | 7 lines |
| `iis-w3svc1.log` | IIS W3C | HTTP requests | `c-ip, cs-method, cs-uri-stem, cs-uri-query, cs(User-Agent), sc-status` | 7 requests (+4 headers) |

Which file carries what: **brute force / spray** → `security.csv` (4625/4624); **web shell** →
`iis-w3svc1.log` + `sysmon.jsonl`; **service crash/exploit** → `system.csv` + `sysmon.jsonl`.

Quick counts:
```bash
awk -F, 'NR>1{print $2}' samples/security.csv | sort | uniq -c    # event-id histogram
wc -l samples/*.csv samples/*.jsonl ; grep -vc '^#' samples/iis-w3svc1.log
```

---

## Exercise 2 — Brute force vs password spray

**Aggregate failures by source, then by account:**
```bash
# failures per (IP, account)
awk -F, '$2==4625{print $7, $5, "type"$6}' samples/security.csv | sort | uniq -c | sort -rn
```
PowerShell equivalent:
```powershell
Import-Csv samples\security.csv | ? EventID -eq 4625 |
  Group-Object IpAddress,TargetUserName,LogonType | Sort-Object Count -Desc |
  Select Count,Name
```

**(a) Password spray** — source `203.0.113.66`, **8 distinct accounts**, **1 attempt each**, `LogonType 3`,
`AuthenticationPackageName NTLM`, window **09:05:03–09:05:31**, each paired with a **4776** (NTLM
validation) on the host, all `SubStatus 0xC000006A` → **wrong password, valid-looking accounts**. Accounts:
`alice, bob, carol, dave, eve, svc_sql, svc_backup, Administrator`. **All failed** (no 4624 at this time).
```bash
awk -F, '$2==4625 && $6==3 && $7=="203.0.113.66"{print $5}' samples/security.csv | sort -u | wc -l   # -> 8
```

**(b) Brute force** — source `203.0.113.66`, **one account** (`Administrator`), **38 attempts**,
`LogonType 10` (**RDP**), window **09:15:02–09:19:21**, `SubStatus 0xC000006A`.
```bash
awk -F, '$2==4625 && $5=="Administrator" && $6==10 && $7=="203.0.113.66"' samples/security.csv | wc -l   # -> 38
```

**Detections.** Spray → **D2** (`distinct(TargetUserName) ≥ 5` per source); brute force → **D1**
(`count ≥ 10` per source+account). A raw-volume rule alone (D1) **misses the spray** because each account
sees only one failure — you must count *distinct accounts per source* to catch it.

---

## Exercise 3 — Did the attacker get in?

Look for a **4624 from an IP that was just failing** against the same account:
```bash
awk -F, '$2==4624 && $7=="203.0.113.66"' samples/security.csv
# 2026-11-03T09:19:52,4624,...,Administrator,10,203.0.113.66,...,0x5C8E41,...
grep ',4672,' samples/security.csv    # 09:19:53 LogonId 0x5C8E41 -> admin privileges assigned
```

**The breach:** `Administrator`, **`LogonType 10` (RDP)**, from **`203.0.113.66`**, at **09:19:52**,
`LogonId 0x5C8E41`, immediately followed by **4672** at **09:19:53** (SeDebugPrivilege, SeTcbPrivilege,
SeBackupPrivilege, SeTakeOwnership) — an admin session. 38 failures → 1 success from the same source =
**successful brute force (D3)**.

**Why the 08:40 `jsmith` success is benign** (and must be excluded): it is also "failures then success,"
but the source is the **internal** admin workstation `198.51.100.25`, only **2** failures (typos), and
`jsmith` is a normal user — not 38 attempts from an external IP against the built-in `Administrator`. The
**discriminators** are *source IP (external vs internal)*, *attempt count*, and *target account*.

---

## Exercise 4 — The web shell

**Step 1 — IIS log (`iis-w3svc1.log`).** Filter the attacker IP / scripted agent:
```bash
grep '203.0.113.66' samples/iis-w3svc1.log
```
```
10:02:54  POST /app/upload.aspx            200   python-requests/2.32    <- drop
10:03:08  GET  /app/uploads/t3mp.aspx c=whoami      200                  <- use
10:03:40  GET  /app/uploads/t3mp.aspx c=net+user    200
10:04:01  GET  /app/uploads/t3mp.aspx c=powershell+-enc+SQBFAFgA  200
```
Tells: a **non-browser User-Agent** (`python-requests`), a `POST` upload immediately followed by `GET`s to
a **brand-new** path under `/uploads/`, a **`c=`/`cmd`-style query string**, all **200**, all from one
external IP.

**Step 2 — Sysmon file-create (Event 11):**
```bash
jq -c 'select(.EventID==11)|{UtcTime,Image,TargetFilename}' samples/sysmon.jsonl
# w3wp.exe created C:\inetpub\wwwroot\app\uploads\t3mp.aspx  @ 10:02:55
```
A **web worker writing an `.aspx` into its own web root** — abnormal.

**Step 3 — Sysmon process chain (Event 1) + egress (Event 3):**
```bash
jq -c 'select(.EventID==1 and (.ParentImage|test("w3wp")))|{UtcTime,Image,CommandLine,User}' samples/sysmon.jsonl
jq -c 'select(.EventID==3)|{UtcTime,Image,DestinationIp,DestinationPort}' samples/sysmon.jsonl
```
- `w3wp.exe → cmd.exe /c whoami` @ **10:03:10**, user **`IIS APPPOOL\app`**
  (and `cmd → whoami.exe` @ 10:03:11)
- `w3wp.exe → powershell.exe -nop -w hidden -enc …` @ **10:04:02**
- `powershell.exe → 203.0.113.66:443` (Event 3) @ **10:04:20** = **C2 egress**

**Verdict:** confirmed web shell on `WIN-WEB01` (`t3mp.aspx`), initial exec at 10:03:10, C2 at 10:04:20,
running as the app-pool identity. **Detections D6** (Sysmon 11 `.aspx` in web root by `w3wp`), **D5**
(service → shell), **D7** (IIS request pattern) — three independent sources agreeing. ATT&CK **T1190 +
T1505.003**.

---

## Exercise 5 — The exploited service

**System log (`system.csv`) around 10:30:**
```bash
grep -E ',(7031|1000|7036|7045),' samples/system.csv
```
- **7031** @ 10:30:01 — `AcmeSyncSvc` terminated unexpectedly, "restart in 5000 ms"
- **1000** @ 10:30:02 — Application Error: `acmesyncsvc.exe` faulting in `ntdll.dll`, exception
  **`0xc0000005` (access violation)** ← memory-corruption footprint
- **7036** @ 10:30:06 — service re-enters running (auto-restart)
- **7045** @ 10:31:15 — **new service `SysUpdate`**, image **`C:\Windows\Temp\su.exe`**, auto-start,
  **LocalSystem**

**Sysmon — what the service spawned:**
```bash
jq -c 'select(.EventID==1 and (.ParentImage|test("acmesyncsvc")))|{UtcTime,CommandLine,User}' samples/sysmon.jsonl
# acmesyncsvc.exe -> cmd.exe /c "sc create SysUpdate binPath= C:\Windows\Temp\su.exe start= auto"  @ 10:30:05, SYSTEM
```

**Verdict: exploited service, not an ordinary bug.** Justification = crash **with `0xc0000005`** **+** the
**service binary spawning `cmd.exe`** 4s later **+** that `cmd` **creating a new auto-start SYSTEM
service** pointing at `C:\Windows\Temp`, all inside ~75s. A benign crash would show 7031/1000 with **no**
rogue child and **no** 7045. **Detections D8** (crash↔child correlation ±60s), **D5** (service→shell),
**D9** (new service, Temp path). ATT&CK **T1210 / T1203 → T1543.003 / T1569.002**. Contrast the **08:05**
`Windows Update` 7036 — a lone, expected state change, no crash, no child.

---

## Exercise 6 — Baseline the benign noise

| Benign event | Looks like | Discriminator that stops the rule firing |
|--------------|-----------|-------------------------------------------|
| `jsmith` RDP 08:40 (2× 4625 then 4624) from `198.51.100.25` | RDP brute-force success | **Internal** source IP, only 2 failures, normal user — not 38 attempts from external vs `Administrator` |
| `svc_sql` 4624 **type 3 Kerberos** from `192.0.2.30` (09:30 ×3) | SMB spray / lateral logon | **Kerberos** (not NTLM), known app host, **successes not failures**, recurring schedule |
| `Windows Update` 7036 @ 08:05 | Service-exploit restart | **No** preceding 7031/1000 crash and **no** rogue child process |
| Browser IIS hits (`198.51.100.40/41/42`, `Chrome`, 200) | Web-shell requests | Real **browser** User-Agent, static pages (`default.aspx`/`style.css`), **internal** IPs, no `c=`/`cmd` query |
| `gpupdate /force` Sysmon 1 (parent `svchost.exe`, SYSTEM) | Service → shell (D5) | Parent is `svchost`, not a *web/DB/LOB service binary*; `gpupdate` is expected GPO maintenance |

**False positives this explains:** D1 would fire on the `jsmith` typos (suppress by requiring an external
source + higher threshold); D5 would fire on the `gpupdate` child (allowlist `svchost→gpupdate`); D6 would
fire on a legitimate web deploy (require the writer to *not* be `w3wp`, i.e. come from a deploy pipeline).

---

## Exercise 7 — Write and fire the detections

**D3 — successful RDP brute force (PowerShell):**
```powershell
$ev = Import-Csv samples\security.csv
$badSrc = ($ev | ? {$_.EventID -eq 4625 -and $_.LogonType -eq 10} |
           Group-Object IpAddress,TargetUserName | ? Count -ge 10 |
           ForEach-Object { ($_.Name -split ',')[0].Trim() })
$ev | ? {$_.EventID -eq 4624 -and $_.LogonType -eq 10 -and $_.IpAddress -in $badSrc}
# -> the single 09:19:52 Administrator / 203.0.113.66 breach, benign jsmith excluded
```

**D2 — password spray (awk):**
```bash
awk -F, '$2==4625 && !seen[$7 SUBSEP $5]++ {cnt[$7]++} END{for(ip in cnt) if(cnt[ip]>=5) print ip, cnt[ip]" accounts"}' samples/security.csv
# -> 203.0.113.66 8 accounts   (portable: counts distinct accounts per source IP)
```

**D5/D6 — web shell (jq):**
```bash
jq -c 'select(.EventID==1 and (.ParentImage|test("w3wp|sqlservr|spoolsv|services\\.exe")) and (.Image|test("cmd|powershell|whoami|net\\.exe|certutil|rundll32")))' samples/sysmon.jsonl
jq -c 'select(.EventID==11 and (.Image|test("w3wp")) and (.TargetFilename|test("inetpub.*\\.(aspx|ashx|asmx|php)$")))' samples/sysmon.jsonl
# -> the w3wp->cmd/powershell chain + the t3mp.aspx create; benign browser hits produce no Sysmon 1/11
```

**D8/D9 — service exploit (awk + jq):**
```bash
awk -F, '$2==1000 && /0xc0000005/{print "crash",$1,$6} $2==7045{print "newsvc",$1,$6}' samples/system.csv
jq -c 'select(.EventID==1 and (.CommandLine|test("sc +create")))' samples/sysmon.jsonl
```
Each selects only the attack records; the benign `Windows Update` 7036 and `gpupdate` Sysmon 1 are not
matched. Known FPs restated per rule from the D-table in `content.md`.

---

## Exercise 8 — Triage report (capstone)

**Unified incident timeline (UTC, 2026-11-03):**

| Time | Host | Actor / IP | Event | ATT&CK | Data source | Detection | Verdict |
|------|------|-----------|-------|--------|-------------|-----------|---------|
| 08:40 | WIN-SRV01 | jsmith / 198.51.100.25 | 2×4625 then 4624 type10 | — | Security | (D1 suppressed) | **Benign** (internal typo) |
| 09:05:03–31 | WIN-SRV01 | 203.0.113.66 | SMB/NTLM spray, 8 accts, 8×4625 type3 + 4776 | T1110.003 | Security | **D2** | TP (failed) |
| 09:15:02–09:19:21 | WIN-SRV01 | 203.0.113.66 | RDP brute, 38×4625 type10 on Administrator | T1110.001 / T1021.001 | Security | **D1** | TP |
| **09:19:52** | WIN-SRV01 | 203.0.113.66 | **4624 type10 + 4672 — BREACH** | T1133 / T1078 | Security | **D3** | **TP — compromise** |
| 10:02:54–55 | WIN-WEB01 | 203.0.113.66 | upload.aspx (IIS 200) + Sysmon 11 `t3mp.aspx` | T1190 / T1505.003 | IIS + Sysmon 11 | **D6/D7** | TP |
| 10:03:10 | WIN-WEB01 | IIS APPPOOL\app | `w3wp→cmd /c whoami` | T1505.003 | Sysmon 1 | **D5** | TP |
| 10:04:20 | WIN-WEB01 | powershell | Sysmon 3 → 203.0.113.66:443 | T1071 | Sysmon 3 | (D5 follow-on) | TP (C2) |
| 10:30:01–06 | WIN-SRV01 | — | AcmeSyncSvc 7031 + 1000 `0xc0000005` + 7036 | T1210 / T1203 | System | **D8** | TP |
| 10:30:05 | WIN-SRV01 | SYSTEM | `acmesyncsvc.exe→cmd /c sc create SysUpdate` | T1569.002 | Sysmon 1 | **D5** | TP |
| 10:31:15 | WIN-SRV01 | SYSTEM | 7045 new service `SysUpdate` (Temp, auto) | T1543.003 | System | **D9** | TP |

**Severity:** the 09:19:52 RDP breach (admin on a server) and the two code-execution footholds (web shell,
service exploit) are **critical**; the failed spray is **medium** (precursor). **Mitigations** (ranked, per
`content.md`): remove RDP/SMB from external exposure (VPN/bastion) + MFA + lockout; patch `AcmeSyncSvc`;
least-privilege app-pool + deny-write web root + WAF; monitor 7045/4697; centralise Security/System/Sysmon/
IIS to the SIEM.

**Reproducibility honesty:** the **auth scenarios (spray, brute force, breach) are reproducible** on your
own VM (`Enable-ServerAuditing.ps1`, then wrong/right passwords). The **web shell and service exploit were
analysed from the shipped synthetic samples** — their telemetry is faithful, but reproducing it would
require real exploit code, which this defensive module does not provide. Mark those two rows **"sample"**
and the three auth rows **"reproducible"** in your report.

---

## Self-check quiz

1. Which logon type appears in a 4624/4625 for an **RDP** session, and which for an **SMB** network logon?
2. A 4625 shows `SubStatus 0xC000006A`. What failed, and does the account exist?
3. You see 40 `4625` for one account from one IP, then nothing. Is this a breach? What single event would
   change your answer?
4. How do you detect a **password spray** when each account sees only one failed logon?
5. Why is `w3wp.exe` spawning `cmd.exe` almost always malicious, and which Sysmon event ID shows it?
6. Which System-log event IDs and which **exception code** indicate a service was likely *exploited* rather
   than merely restarted?
7. A new service appears via **7045** with `ImagePath = C:\Windows\Temp\su.exe`. Why is the path a red
   flag, and what ATT&CK technique is this?
8. Name the three data sources you correlate to confirm a web shell, and the single field in the IIS log
   that most often betrays automated exploitation.
9. Two logons both show "failures then success." What three fields let you call one benign and one a
   breach?
10. Which ATT&CK technique covers "Exploit Public-Facing Application," and which covers "Exploitation of
    Remote Services"?

### Answers

1. **Type 10** (RemoteInteractive) for RDP; **type 3** (Network) for SMB.
2. **Wrong password**; the **account exists** (a non-existent user gives `0xC0000064`).
3. Not yet a breach — it is a failed brute force. A **4624 from the same source IP for the same account**
   (as at 09:19:52 here) would make it a successful compromise (**D3**).
4. Aggregate 4625 by **source IP** and count **distinct `TargetUserName`** (≥5 in a window), not raw
   volume — **D2**.
5. A web worker serves requests; it has no reason to launch a shell, so `w3wp→cmd/powershell` indicates
   code execution via a web shell/exploit. **Sysmon Event 1** (`ParentImage`/`Image`), **D5**.
6. **7031/7034** (unexpected termination) and **1000** (Application Error) with exception **`0xc0000005`**
   (access violation), especially when **time-correlated with a rogue child process** — **D8**.
7. Services legitimately live in `Program Files`/`System32`, not `\Temp`; a Temp/auto-start/LocalSystem
   service is classic exploit follow-on. **T1543.003** (Create/Modify System Process: Service) — **D9**.
8. **IIS/W3C log + Sysmon Event 11 (file create) + Sysmon Event 1 (process chain)**; the giveaway field is
   usually the **`cs(User-Agent)`** (scripted agents like `python-requests`/`curl`) alongside a `cmd`-style
   `cs-uri-query`.
9. **Source IP** (internal vs external), **number of failures** (a couple vs dozens), and **target
   account** (a normal user vs the built-in `Administrator`).
10. **T1190** (Exploit Public-Facing Application) and **T1210** (Exploitation of Remote Services).
