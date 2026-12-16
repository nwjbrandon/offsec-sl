# Answers: SIEM Part Two — Multi-Stage Intrusion (Capstone)

Course: SOC-200, Module 16. Full worked investigation for the capstone lab. The data is the synthetic,
fabricated `../lab/data/events.ndjson` (seed=216 snapshot from `../lab/scripts/gen_intrusion_logs.py`).
Exact byte counts and the beacon `cv` shift slightly if you regenerate with a new seed — the **shape**
of each result is what matters. Every detection below can be fired offline with
`../lab/scripts/hunt.py` (shown) or reproduced as a KQL/EQL query in Kibana.

**The whole intrusion is one principal on one host:** `CORP\jsmith` on `WS01` (`10.10.10.21`), over
**2025-03-11 13:02–13:38 UTC**, buried in ~900 benign baseline events. The benign look-alikes are
`WS02`, benign SSH to `WEB01` (users `achen`/`bwong` from `10.10.10.22`), NTP, and a chatty
CDN-like DNS parent — none of which a tuned detection fires on.

Run everything at once: `cd ../lab/scripts && python3 -I hunt.py`.

---

## Exercise 1 — Ingest and verify the pipeline

`python3 -I hunt.py --list` and `hunt.py` report the dataset. Source counts (seed=216):

| `event.dataset` | count | carries |
|-----------------|-------|---------|
| `windows.security` | 303 | `event.code` (4624/4688/4698/4720/4728/4662/4769/7045), logon type, Kerberos enc |
| `windows.sysmon` | 269 | `event.code` 1/10/13, `process.parent.name`/`command_line`, `registry.path` |
| `zeek.conn` | 193 | `source.ip`→`destination.ip:port`, bytes, `tls.client.ja3` |
| `zeek.dns` | 134 | `dns.question.name`/`.type`, answers |
| `linux.auth` | 54 | `event.action` ssh_login/sudo, `event.outcome` |

**~953 events, time range 2025-03-11 12:30–13:38 UTC.** Field map for the five cues:
(a) Windows code = `event.code`; (b) process parent/child = `process.parent.name` / `process.name`;
(c) TLS JA3 = `tls.client.ja3`; (d) Kerberos encryption = `kerberos.ticket_encryption`; (e) Linux
outcome = `event.outcome`. In Kibana, ensure `source.ip`/`destination.ip` map to type `ip` (the
`load_elastic.py` mapping does this) so CIDR filters like `source.ip : "10.10.10.0/24"` work.

---

## Exercise 2 — Find patient zero

`user.name : "jsmith"` + `host.name : "WS01" or source.ip : "10.10.10.21"`, sorted by time, reveals the
whole campaign from one principal/host across **all five sources**:

```
13:05  sysmon   WINWORD.EXE -> powershell.exe (-enc, hidden)          [endpoint]
13:05+ zeek     beacon 10.10.10.21 -> 203.0.113.50:443 (rare JA3)     [network]
13:10  sysmon   Run key + schtasks "OneDrive Sync"                    [endpoint]
13:15  sysmon   rundll32.exe -> lsass.exe (0x1010)                    [endpoint]
13:18  sysmon   net group "Domain Admins" / nltest ; 4662 burst DC01  [endpoint + AD]
13:25  security 4624 NTLM type-3 + 7045 PSEXESVC on FS01 from .21      [AD/lateral]
13:27  linux    ssh jsmith from 10.10.10.21 + sudo cat /etc/shadow    [Linux pivot]
13:30  security 4769 RC4 (Kerberoast) ; 13:32 4662 DCSync on DC01      [AD attack]
13:34  security 4720 svc_helpdesk + 4728 -> Domain Admins             [AD persistence]
13:37  zeek     ~48 MB egress to 203.0.113.50 + DNS TXT exfil burst    [exfil]
```

**Patient zero = `jsmith` / `WS01` / `10.10.10.21`**, responsible for ≥6 suspicious actions across
endpoint, network and AD. That single cross-source pivot is the backbone of the whole investigation.

---

## Exercise 3 — Initial access and execution

```
python3 -I hunt.py --only office-spawn
python3 -I hunt.py --only encoded-ps
```
- **Execution:** `2025-03-11T13:05:00Z WS01 WINWORD.EXE -> powershell.exe` (Sysmon code 1, also Security
  4688), command line `powershell.exe -nop -w hidden -enc JABzAD0ATgBlAHcA...` — hidden window +
  base64 `-enc` spawned by a document is the macro-execution tell.
- **Delivery:** at `13:02` a `zeek` file download of `Invoice_Q1_Mar.doc` (`http.host
  files.partner-portal.example`) to `WS01` precedes it — the phishing document.

**MITRE:** T1566.001 (spearphishing attachment) → T1204.002 (user execution) → T1059.001 (PowerShell).
**Response:** kill the process; Attack-Surface-Reduction rule "block Office child processes"; AMSI.

---

## Exercise 4 — C2 beacon (and rejecting NTP)

```
python3 -I hunt.py --only beacon
```
```
10.10.10.21->198.51.100.123:123 svc=ntp n=32 mean=64.0s cv=0.000 [periodic-known(ntp)]
10.10.10.21->203.0.113.50:443   svc=ssl n=39 mean=58.5s cv=0.120 [BEACON?]
```
**Beacon = `10.10.10.21 → 203.0.113.50:443`:** ~39 small, symmetric SSL flows (~180–260 B out, 300–520 B
back), mean ~58 s, **cv ≈ 0.12** (regular even with jitter), carrying the **rare JA3
`e7d705a3286e19ea42f587b344ee6865`** that appears on nothing benign. **Why NTP is not an alert:** the
NTP channel has an even *lower* cv (~0.0 — the most regular thing in the data) but its destination and
`service=ntp` are a legitimately periodic, allowlisted service. Periodicity is a candidate, not a
verdict (the Module 11 lesson). **MITRE:** T1071.001 / T1573. **Response:** block the C2 IP; egress
allow-listing; forward proxy.

---

## Exercise 5 — Persistence and credential access

```
python3 -I hunt.py --only persistence
python3 -I hunt.py --only lsass
```
- **Persistence:** Sysmon code 13 Run-key write
  `HKU\...\CurrentVersion\Run\OneDriveSync = C:\Users\jsmith\AppData\Roaming\odsync.exe` at 13:10, then
  `schtasks /create /sc minute /mo 30 /tn "OneDrive Sync" /tr ...\odsync.exe` and Security **4698**. The
  "OneDrive Sync" name is masquerading; the payload lives in a user-writable `AppData` path.
  **T1547.001 / T1053.005.**
- **Credential access:** Sysmon code **10** `rundll32.exe -> lsass.exe` with `granted_access=0x1010` and
  a `call_trace` referencing `odsync.exe` (the implant) — a non-system process reading LSASS memory.
  **T1003.001.**

**Response:** remove the Run key and task; isolate the host; enable Credential Guard; rotate any
credentials that were resident on WS01.

---

## Exercise 6 — AD enumeration and lateral movement

```
python3 -I hunt.py --only ad-enum
python3 -I hunt.py --only lateral
python3 -I hunt.py --only linux-pivot
```
- **Discovery:** `net group "Domain Admins" /domain`, `net user /domain`, `nltest /dclist:corp.local`
  (Sysmon 1, parent `powershell.exe`, 13:18–13:19), plus a **burst of 28 `4662` LDAP directory reads on
  DC01 from a single principal** (BloodHound-style). *Dedupe the 28 into one "AD recon burst" alert.*
  **T1087.002 / T1069.002.**
- **Lateral (Windows):** Security **4624 type-3, package NTLM** on **FS01** from `10.10.10.21`, then
  **7045** installing **`PSEXESVC`**, then `PSEXESVC.exe -> cmd.exe /c whoami` (13:25). NTLM network
  logon + a service install from a workstation is textbook PsExec/PtH. **T1021.002 / T1570.**
- **Lateral (Linux):** on **WEB01**, `13:27 Accepted password for jsmith from 10.10.10.21` then
  `13:27 sudo ... COMMAND=/bin/cat /etc/shadow`. The benign SSH noise (achen/bwong from `10.10.10.22`)
  is separated by **principal + origin IP + the shadow read**.

**Why `source.ip` mattered:** the FS01 and WEB01 events live under `host.name=FS01/WEB01`, not WS01 —
pivoting on `host.name` alone would miss them. You must follow the principal **and** the origin
`source.ip` (10.10.10.21) to see the lateral spread.

---

## Exercise 7 — AD attack and AD persistence

```
python3 -I hunt.py --only kerberoast
python3 -I hunt.py --only dcsync
python3 -I hunt.py --only ad-persist
```
- **Kerberoasting:** three **4769** TGS requests at 13:30 with
  `kerberos.ticket_encryption = 0x17` (**RC4-HMAC** — the roastable tell) for SPNs
  `MSSQLSvc/sql01.corp.local:1433`, `HTTP/web01.corp.local`, `CIFS/fs01.corp.local`, from
  `jsmith`@10.10.10.21. **T1558.003.**
- **DCSync:** two **4662** `Control Access` events at 13:32 with replication properties
  `DS-Replication-Get-Changes` / `-All` (GUIDs `1131f6aa…` / `1131f6ad…`) from `jsmith`@10.10.10.21.
  **A workstation user performing directory replication is impossible by role** — the legitimate
  principal is the Azure AD Connect sync server, which you allowlist. That enrichment flips it from
  "odd" to "confirmed domain compromise." **T1003.006.**
- **AD persistence:** **4720** creates `svc_helpdesk`, then **4728** adds it to **Domain Admins**, both
  by `jsmith` at 13:34. **T1136.002 / T1098.**

**Response:** assume domain compromise — disable `svc_helpdesk`, rotate `krbtgt` twice and all
privileged/SPN credentials, review every recent 4720/4728/4769, engage IR.

---

## Exercise 8 — Exfiltration

```
python3 -I hunt.py --only exfil
```
```
13:37 large egress 10.10.10.21->203.0.113.50:443 orig_bytes=48,500,000
DNS exfil? parent=exfil.partner-portal.example TXT_queries=44 avg_label_entropy=4.21
```
- **Bulk egress:** a single `zeek.conn` flow with `source.bytes ≈ 48 MB` to **`203.0.113.50`** (the C2),
  carrying the **same rare JA3** as the beacon — one host, one channel, both ends of the intrusion.
  **T1041.**
- **DNS exfil:** 44 `TXT` queries to one parent `exfil.partner-portal.example` with ~30-char,
  high-entropy (~4.2 bits/char) near-unique labels. **Why the CDN-like parent is not exfil:** it is
  high *volume* but low entropy and uses `A` records — volume alone false-positives (Module 11's
  volume × entropy × record-type rule). **T1048.**

**Response:** block the destination at the egress; DLP; force DNS through monitored resolvers.

---

## Exercise 9 — Correlation rule

**EQL sequence (SIEM path):**
```
sequence by host.name with maxspan=10m
  [ process where event.code == "1"
        and process.parent.name in ("WINWORD.EXE","EXCEL.EXE","OUTLOOK.EXE")
        and process.name == "powershell.exe" ]
  [ network where event.dataset == "zeek.conn"
        and not destination.ip in ("198.51.100.123")          /* NTP allowlist */
        and destination.port == 443 ]
```
Fires on `WS01` (Office→PowerShell at 13:05, beacon starting 13:05+ to 203.0.113.50) and on nothing
else — `WS02`'s benign Office/Teams never spawns an encoded shell, and the only periodic external
channel left is NTP, which the allowlist removes.

**Offline equivalent:** `office-spawn` and `beacon` both return `WS01`/`10.10.10.21`; join on host.
A second high-value correlation: **`lsass` then (`kerberoast` or `dcsync`) by the same principal** — the
credential theft that precedes the AD attack.

**Why no false positive:** each benign look-alike breaks a clause — NTP is allowlisted; normal browsing
has high cv; benign Office never spawns `-enc` PowerShell; routine 4624s are not NTLM-type-3 service
installs.

---

## Exercise 10 — Capstone: timeline + coverage/gap analysis

**Incident timeline** (all `CORP\jsmith` @ `WS01` 10.10.10.21; times UTC; values vary by seed):

| # | Time | Source | Evidence | ATT&CK | Action |
|---|------|--------|----------|--------|--------|
| 1 | 13:02 | zeek | download `Invoice_Q1_Mar.doc` from `files.partner-portal.example` | T1566.001 | block sender/domain |
| 2 | 13:05 | sysmon/security | `WINWORD.EXE → powershell.exe -enc -w hidden` | T1204.002,T1059.001 | kill proc; ASR; AMSI |
| 3 | 13:05–13:42 | zeek.conn | beacon → `203.0.113.50:443`, cv≈0.12, JA3 `e7d705…` | T1071.001,T1573 | block C2; egress allow-list |
| 4 | 13:10 | sysmon/4698 | Run key + schtasks "OneDrive Sync" → `odsync.exe` | T1547.001,T1053.005 | remove key/task |
| 5 | 13:15 | sysmon(10) | `rundll32.exe → lsass.exe` 0x1010 | T1003.001 | isolate; Credential Guard |
| 6 | 13:18 | sysmon/4662 | `net group "Domain Admins"`, `nltest`; 28× LDAP read burst on DC01 | T1087.002,T1069.002 | honey objects; dedupe burst |
| 7 | 13:25 | security | 4624 NTLM type-3 + 7045 `PSEXESVC` on FS01 from .21 | T1021.002,T1570 | isolate FS01; SMB signing |
| 7b | 13:27 | linux.auth | ssh `jsmith` from .21 + `sudo cat /etc/shadow` on WEB01 | T1021.004 | isolate WEB01; rotate creds |
| 8 | 13:30 | 4769 | Kerberoast TGS RC4 (`0x17`) for 3 SPNs | T1558.003 | strong SPN passwords |
| 8b | 13:32 | 4662 | DCSync `Get-Changes[-All]` from a workstation user | T1003.006 | restrict repl rights; rotate krbtgt |
| 9 | 13:34 | 4720+4728 | create `svc_helpdesk`, add to Domain Admins | T1136.002,T1098 | disable account; alert DA changes |
| 10 | 13:37 | zeek | ~48 MB egress to C2 (same JA3) + DNS TXT exfil | T1041,T1048 | block egress; DLP |

**The shared rare JA3 `e7d705…`** links the C2 beacon (stage 3) and the exfil flow (stage 10); the
shared principal/host/origin-IP links everything.

**Coverage / gap analysis:**

| Stage | Detectable from shipped telemetry? | Status / prerequisite |
|-------|------------------------------------|-----------------------|
| 1 Initial access | yes (download + Office exec) | [reproduced] |
| 2 Execution | yes (process-create + `-enc`) | [reproduced] |
| 3 C2 beacon | yes (cv + JA3 + volume) | [reproduced]; *live JA3 is* [reasoned] |
| 4 Persistence | yes (Sysmon 13/1 + 4698) | [reproduced] |
| 5 LSASS access | yes (Sysmon 10) | [reproduced]; *in-memory-only cred theft would be* [reasoned] |
| 6 AD enum / lateral | yes (cmds + 4662 + 4624/7045 + Linux) | [reproduced] |
| 7 AD attack | yes (4769 RC4 + 4662 repl) | [reproduced]; *needs directory-service auditing SACL on* |
| 8 AD persistence | yes (4720/4728) | [reproduced] |
| 9 Exfil | yes (bytes + DNS entropy) | [reproduced]; *content is encrypted →* metadata only |
| — Threat-intel match | n/a offline | [reasoned] — no feed is contacted in the lab |

**Honest gaps:** a long-sleep/low-jitter beacon could slip under the cv/volume thresholds; an in-memory
payload with no child process and no LSASS handle evades stages 2 and 5 (mitigation: Script Block
Logging 4104 + AMSI ingested); DCSync is only visible if the DC's replication-property auditing is
enabled; live JA3 and intel enrichment require a real sensor and TI platform. Reconstructing the full
chain from the shipped data is the pass condition; the gaps are what you would instrument next.

---

## Self-check quiz

1. Why is normalization to a common schema (ECS) the *precondition* for correlation, not just a tidiness
   choice?
2. You get a tip "jsmith looks odd." What two queries pivot fastest into the whole intrusion, and why do
   you need both `host.name` and `source.ip`?
3. The NTP channel has a *lower* inter-arrival cv than the C2 beacon. Why is the beacon the alert and NTP
   not?
4. What single `conn.log`/`zeek.conn` artefact links the C2 beacon and the exfil flow, and what does it
   tell you?
5. Which Windows event code + field value is the decisive Kerberoasting tell, and which is the decisive
   DCSync tell?
6. Why is a DCSync `4662` from `jsmith` on a workstation "confirmed" rather than merely "suspicious"
   — what enrichment makes that call?
7. The AD-enumeration stage produced 28 `4662` events but counts for one alert. State the triage
   principle at work.
8. Give an EQL/pseudo correlation rule that fires on this intrusion's execution→C2 but not on the benign
   baseline, and name the clause that rejects NTP.
9. Distinguish a *detection* from a *hunt*. Give one stage here best found by a hunt and the hunting
   technique you used.
10. Name three stages that are **[reasoned]** rather than fully reproducible offline, and the telemetry
    or auditing each would need to become **[reproduced]**.

### Answers

1. Because each source names the same entity differently (`SubjectUserName` vs `User` vs `user` vs an IP
   in a Zeek flow). Without one schema you cannot ask "everything `jsmith`/`10.10.10.21` did across all
   sources" — the core investigative query. Normalize once at ingest so every rule/dashboard/query
   speaks one language.
2. `user.name : "jsmith"` (the principal across all sources) and
   `host.name : "WS01" or source.ip : "10.10.10.21"` (the host and its outbound actions). You need
   `source.ip` because the lateral events on FS01/WEB01 are logged under *those* hosts — pivoting on
   `host.name` alone misses the move.
3. Periodicity is a *candidate*, not a verdict. NTP's destination/`service` is a legitimately periodic,
   **allowlisted** service; the beacon points at a non-allowlisted external IP, with small symmetric
   transfers and a rare non-browser JA3. Enrichment/allowlist decides it.
4. The **rare JA3 `e7d705…`** appears on both the beacon and the 48 MB egress and on nothing benign —
   it ties the two network events to one non-browser TLS client (the implant).
5. Kerberoasting: **4769** with `kerberos.ticket_encryption = 0x17` (RC4-HMAC). DCSync: **4662**
   `Control Access` with replication property `DS-Replication-Get-Changes[-All]` (GUIDs `1131f6aa…` /
   `1131f6ad…`).
6. Identity/asset enrichment: directory replication is a role reserved for DCs and the AD-sync server,
   which you allowlist. A *workstation user* performing it is impossible-by-role, so the event is a
   confirmed compromise, not an anomaly to investigate.
7. **Dedupe bursts and rank by impact, not count.** The 28 reads are one logical action ("AD recon
   burst"); collapsing them prevents alert fatigue, and a single 4728 "added to Domain Admins" outranks
   all 28 by severity.
8. `sequence by host.name with maxspan=10m [ process: Office parent spawns powershell.exe ]
   [ network: zeek.conn to a non-allowlisted dst:443 ]`. The `not destination.ip in (<NTP>)` (or a
   periodic-service allowlist) clause rejects NTP.
9. A **detection** is a pre-written rule for a known pattern (fires automatically, scales, catches only
   the anticipated). A **hunt** is analyst-driven search for the unanticipated. Example: the C2 beacon
   via **stacking/aggregation + outlier** (group `zeek.conn`, rank by cv, stack rare JA3) — a hunt that,
   once proven, becomes a standing rule.
10. Live **JA3 computation** (needs a real sensor; the lab JA3 is a fixed synthetic value); **threat-intel
    enrichment** (needs a TI feed — none is contacted offline); **in-memory execution / long-sleep C2**
    (needs Script Block Logging 4104 + AMSI and longer-window beacon analytics); and **DCSync** depends
    on the DC having replication-property auditing (SACL) enabled.
