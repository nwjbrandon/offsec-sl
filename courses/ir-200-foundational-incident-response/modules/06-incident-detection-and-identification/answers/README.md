# Answers: Incident Detection and Identification

Course: IR-200, Module 06 · Level 200 (OSIR)

Full worked solutions for every exercise, the reasoning at each decision point, and a self-check
quiz. `solution_submission.json` in this folder is the complete key — you can submit it to see all
five flags at once:

```bash
curl -s http://localhost:8660/grade \
  -H 'Content-Type: application/json' \
  --data-binary @../answers/solution_submission.json | jq .
# -> score 5, all five flags
```

Run each query below from the `lab/` directory so the `data/` paths resolve.

## Exercise 1 — Build the visibility map

Match each goal to the source that *natively* carries the field you key on:

| Goal | Answer | Field / record you rely on |
|------|--------|---------------------------|
| g1 process + parent + command line | `sysmon` | Sysmon EID 1 `Image` / `ParentImage` / `CommandLine` |
| g2 who logged on, logon type, source IP | `windows_security` | 4624 `LogonType`, `IpAddress` |
| g3 share access (ADMIN$, Finance) | `windows_security` | 5140 `ShareName` |
| g4 domain a host resolved | `dns` | `query` / `answer` |
| g5 bytes sent to an external IP | `network_conn` | flow `bytes_out` |
| g6 SSH auth to a Linux host | `auth` | `sshd` accepted/closed |

Reasoning: g1 and g2 are the classic trap — command-line process data is Sysmon (or 4688 on Windows
Security with command-line auditing enabled), while *logon* semantics (type, source) are Windows
Security 4624. Share access (g3) is **also** Windows Security (5140), not Sysmon — Sysmon does not log
SMB share opens. Bytes transferred (g5) only exist in flow/firewall data, never in the endpoint
process event.

**Flag: `FLAG{telemetry_sources_mapped}`**

## Exercise 2 — Apply detection logic and collect the hits

```bash
# det_office_spawns_encoded_ps  -> s-002
jq -r 'select(.event_id==1
        and (.parent_image|ascii_downcase|test("winword.exe|excel.exe|powerpnt.exe"))
        and (.image|ascii_downcase|endswith("powershell.exe"))
        and (.command_line|ascii_downcase|test("-enc"))) | .id' data/sysmon.jsonl
# s-002

# det_lsass_dump  -> s-008
jq -r 'select(.event_id==1
        and (.command_line|ascii_downcase|test("comsvcs.dll"))
        and (.command_line|ascii_downcase|test("minidump"))) | .id' data/sysmon.jsonl
# s-008

# det_kerberoast_rc4  -> w-003
jq -r 'select(.event_id==4769 and .ticket_encryption_type=="0x17") | .id' data/windows_security.jsonl
# w-003
```

Decision points and dead ends:

- **Why only `s-002` and not `s-012`?** Both command lines contain `-enc`. The discriminator is
  `parent_image`: `s-002`'s parent is `WINWORD.EXE`; `s-012`'s parent is `Code.exe` (VS Code). A rule
  keyed only on `-enc` would catch both and generate a false positive — the parent/child conjunction
  is what makes it precise.
- **Why `comsvcs.dll` *and* `minidump`?** `comsvcs.dll` loads for many benign reasons; it is the
  `MiniDump` export against a PID that makes it credential theft. Requiring both keeps it tight.
- **Why `0x17` and not just "event 4769"?** 4769 fires constantly in normal operation. RC4 (`0x17`)
  for a service account is the anomaly; `w-011` is a legitimate 4769 with AES (`0x12`) and must not
  match. Keying on the encryption type is the whole trick.

**Flag: `FLAG{detections_applied}`**

## Exercise 3 — Triage the SIEM alert queue

| Alert | Verdict | Why |
|-------|---------|-----|
| a-001 Office spawned encoded PS (`s-002`) | **true_positive** | WINWORD → hidden encoded PowerShell on WKSTN-07; corroborated by the C2 callback |
| a-002 encoded PS (`s-012`) | false_positive | parent is `Code.exe`, user `dev_ana`, command decodes to a build string |
| a-003 LSASS MiniDump (`s-008`) | **true_positive** | `rundll32 comsvcs.dll MiniDump` of LSASS — no benign reason |
| a-004 PSEXESVC installed (`s-010`,`w-004`) | **true_positive** | PsExec service on SRV-FILE01 + type-3 logon from WKSTN-07 (lateral movement) |
| a-005 RC4 service ticket (`w-003`) | **true_positive** | 4769 with RC4 for an SPN account = Kerberoasting |
| a-006 host scanning tcp/445 (`n-007/8`) | false_positive | source is `SCAN01` 10.0.5.9, the authorised vulnerability scanner |
| a-007 large transfer (`n-006`) | false_positive | BACKUP01 → internal repo on 445 at 02:05 = nightly Veeam job |
| a-008 new HKCU Run key (`s-014`) | false_positive | created by `CcmExec.exe` (SCCM) deploying Company Portal |
| a-009 beaconing to `cdn-sync-update.net` (`s-003`,`d-001`,`n-001`) | **true_positive** | low-rep domain, WKSTN-07, three sources agree |
| a-010 failed then successful logon (`w-008`,`w-009`) | false_positive | user `rlee` on their own workstation (interactive), status `0xC000006A` = bad password, then success |

The lesson: `a-002` and `a-001` share the same `-enc` command-line field, and `a-007`'s byte count is
*larger* than the real exfil — severity and surface pattern do not decide the verdict; **context**
does. Every FP here is distinguished by one field: the parent image, the source host's role, the
time-of-day/destination, or the creating process.

```bash
# Example: confirm a-002 is benign
grep '"id":"s-012"' data/sysmon.jsonl | jq '{host,parent_image,user}'
# Example: confirm a-006 source is the scanner
jq -r 'select(.id=="n-007")|.src_host' data/network_conn.jsonl   # SCAN01
```

**Flag: `FLAG{alerts_triaged}`**

## Exercise 4 — Author a detection rule (Sigma)

The filled fields (see `solution_submission.json`), and the equivalent real Sigma YAML:

```yaml
title: Office Application Spawning Encoded PowerShell
status: experimental
logsource:
  product: windows
  category: process_creation
detection:
  selection_parent:
    ParentImage|endswith:
      - '\WINWORD.EXE'
      - '\EXCEL.EXE'
      - '\POWERPNT.EXE'
  selection_child:
    Image|endswith: '\powershell.exe'
  selection_enc:
    CommandLine|contains: '-enc'
  condition: all of selection_*
level: high
falsepositives:
  - Rare Office add-ins or macros that legitimately shell out to PowerShell
```

Reasoning: `product: windows` / `category: process_creation` points the rule at the right normalised
source. The three selections combined with `all of selection_*` (the `condition`) are what keep it
precise — drop the parent selection and you catch the developer's `s-012`; drop the `-enc` selection
and you alert on every Office-launched PowerShell. `level: high` because this pattern is almost never
benign. A sensible `falsepositives` entry is a legitimate Office add-in that shells out — rare, worth
noting so the next analyst does not re-investigate it from scratch.

The grader accepts any encoded-command flag variant (`-enc`, `-encodedcommand`, `-e`, `-ec`) and
requires the parent list to include at least `winword.exe` and `excel.exe`.

**Flag: `FLAG{sigma_rule_authored}`**

## Exercise 5 — Scope and identify the incident (capstone)

Confirm, then pivot until the pivots run dry:

```bash
# Confirmation — three sources agree on WKSTN-07 -> 198.51.100.23 / cdn-sync-update.net
grep -h '198.51.100.23' data/sysmon.jsonl data/network_conn.jsonl
jq -r 'select(.query=="cdn-sync-update.net")|"\(.host) \(.answer)"' data/dns.jsonl   # WKSTN-07 198.51.100.23

# Pivot 1 — any OTHER host talking to the C2 IP?  (only WKSTN-07)
jq -r 'select(.dst=="198.51.100.23")|.src_host' data/network_conn.jsonl | sort -u

# Pivot 2 — where did the lateral account authenticate?  (SRV-FILE01, type 3 from 10.0.12.37)
jq -r 'select(.event_id==4624 and (.target_user|test("svc_fileadmin")))|"\(.host) \(.source_ip)"' \
  data/windows_security.jsonl

# Pivot 3 — what happened on SRV-FILE01?  (PSEXESVC, ADMIN$/Finance share access, 7z staging)
jq -r 'select(.host=="SRV-FILE01")|.id' data/windows_security.jsonl
grep '"host":"SRV-FILE01"' data/sysmon.jsonl | jq -r '.id+" "+.command_line'

# The exfil volume (network_conn, bytes_out ~2.3 GB)
jq -r 'select(.dst=="198.51.100.23" and .bytes_out>100000000)|"\(.id) \(.bytes_out)"' data/network_conn.jsonl
```

Scope decisions:

- **compromised_hosts = WKSTN-07, SRV-FILE01.** WKSTN-07 ran the attacker's code and holds the C2;
  SRV-FILE01 received PsExec, was logged into with the stolen account, and had Finance data staged.
- **SRV-DC01 is targeted, not compromised.** It merely *issued* the Kerberoast service ticket
  (`w-003`) — normal DC behaviour responding to a request from WKSTN-07. No attacker code ran on it.
  This distinction changes containment: you investigate the DC and rotate the kerberoastable SPN's
  password, but you do not reimage it.
- **patient_zero = WKSTN-07** (earliest attacker activity, 14:02, via the opened document).
- **c2_domain = cdn-sync-update.net, c2_ip = 198.51.100.23.**
- **lateral_movement_account = svc_fileadmin** (the account in the 4624 type-3 to SRV-FILE01, dumped
  from LSASS on WKSTN-07). **initial_access_user = jmartin** (opened the malicious `.docm`).
- **attack_chain:** T1566 → T1059.001 → T1071 → T1547.001 → T1003.001 → T1021.002 → T1041.
  (Kerberoasting, T1558.003, is a second credential-access technique observed in `w-003`.)

Model identification summary:

> On 2026-12-09 a phishing document opened by jmartin on **WKSTN-07** launched encoded PowerShell
> (T1566 → T1059.001) that beaconed to **cdn-sync-update.net / 198.51.100.23** over HTTPS (T1071),
> established Run-key persistence (T1547.001), and dumped LSASS via `comsvcs.dll MiniDump`
> (T1003.001). Using the stolen **svc_fileadmin** credential the attacker moved laterally with PsExec
> to **SRV-FILE01** (T1021.002), accessed the Finance share, and staged a 7-Zip archive that was
> exfiltrated to the C2 as a ~2.3 GB outbound transfer (T1041). The incident's blast radius is two
> hosts — WKSTN-07 (patient zero) and SRV-FILE01. **SRV-DC01** was *targeted* by a Kerberoast request
> (T1558.003) but ran no attacker code, so it is not compromised. Containment should prioritise
> isolating WKSTN-07 (active C2) and SRV-FILE01, disabling/rotating svc_fileadmin, and resetting the
> kerberoasted SPN account.

**Flag: `FLAG{incident_identified}`**

## Self-check quiz

1. What is the difference between a detection *rule* and an *alert*?
2. Why does the visibility map have to come before rule-writing?
3. Which log source carries SMB share access (ADMIN$, Finance) — and why is it *not* Sysmon?
4. In Sigma, what do the `logsource`, `detection`, `condition`, and `level` blocks each decide?
5. Events `s-002` and `s-012` both contain `powershell … -enc`. What single field separates the true
   positive from the false positive, and why?
6. In the triage 2×2, what is the real-world cost of a false positive, beyond the wasted minutes?
7. Why is a 4769 event with encryption type `0x17` suspicious when `0x12` is not?
8. What does it mean to *scope* an incident, and when do you stop pivoting?
9. SRV-DC01 issued the Kerberoast ticket. Why is it classed as *targeted* rather than *compromised*,
   and how does that change the response?
10. Alert `a-007` reports a larger byte transfer than the real exfiltration (`n-004`). Why is `a-007`
    still a false positive?

### Answers

1. A **rule** is standing logic that evaluates every event; an **alert** is one firing of that rule
   against one event. A rule can produce zero or thousands of alerts. Confirmation of an incident is a
   third thing again — the analyst's verdict, not the rule's.
2. You can only detect what you collect. A perfect rule for a source you don't ship produces nothing;
   the map tells you what is detectable and surfaces gaps as findings before you waste effort.
3. **Windows Security** (event 5140). Sysmon logs process/network/registry/file activity but not SMB
   share opens, so share access is only visible in the Security log.
4. `logsource` = *where* to look (which normalised source); `detection` = *what* to match (the
   selections); `condition` = *how the selections combine* (precision lives here); `level` = *how bad*
   it is if it fires, which drives paging/priority.
5. `parent_image`. `s-002`'s parent is `WINWORD.EXE` (Office spawning PowerShell = malicious); `s-012`'s
   parent is `Code.exe` (a developer's editor = benign). The shared `-enc` field is not decisive;
   context is.
6. Every false positive spends analyst attention and erodes trust in the rule, training the team to
   ignore it — which causes real true positives to be missed later. FPs are a tax on recall, not just
   on time.
7. 4769 (service-ticket request) is constant background noise. RC4 (`0x17`) for a service account is
   the Kerberoasting signal — the attacker requests a weakly-encrypted ticket to crack offline —
   whereas `0x12` (AES) is the normal modern default and is expected.
8. Scoping = pivoting on every confirmed indicator (IP, domain, account, hash, tool) to find every
   host, account and artifact the intrusion touches. You stop when further pivots produce no new
   hosts. The result is the blast radius that containment and eradication must cover.
9. SRV-DC01 only *responded* to a legitimate-looking ticket request; no attacker code executed on it,
   so it is targeted, not compromised. The response is to investigate and rotate the affected SPN's
   password — not to reimage the DC, which over-scoping would wrongly demand.
10. Byte volume and severity do not decide the verdict — context does. `a-007` is BACKUP01 reaching an
    internal repository on tcp/445 at 02:05 (the nightly Veeam job); the destination, host role and
    time all say benign. `n-004` is WKSTN-07 sending 2.3 GB to an *external* C2 IP mid-afternoon.
