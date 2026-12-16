# Answers: Defensive Security Processes

Course: SEC-100 (Cybersecurity Essentials) · Module 25 · Level 100

Worked solutions to the lab in `../lab/`. Try each exercise first — the point is the reasoning, not the
final string. All commands are run from the `lab/` directory.

---

## Exercise 1 — Reconstruct the timeline

**Approach.** Each log file uses its own timestamp format, so the trick is to read them *together* and
sort by real time. First, pull the auth story:

```bash
grep -E "Failed password|Accepted password" telemetry/auth.log
```

You see a block of `Failed password for webadmin from 203.0.113.37` between `02:14:07` and `02:14:52`
(**E3**), immediately followed at `02:14:55` by `Accepted password for webadmin from 203.0.113.37`
(**E1**). Then the endpoint log:

```bash
grep -nE "/tmp/|2088" telemetry/process.log
```

shows the attacker's session (ppid 2088) running, at `02:16:30`+, `curl ... -o /tmp/.cache/update`,
`chmod +x`, then executing it (**E5**). The system log shows the crontab being written at `02:17:10`
(**E4**):

```bash
grep -nE "crontab|CRON" telemetry/syslog
```

The app log shows the `customers.csv` download at `02:19:44` (**E2**):

```bash
grep -n "download" telemetry/app_access.log
```

and the system log shows the cron job firing the implant at `02:20:00` (**E6**: `CRON[...] (webadmin)
CMD (/tmp/.cache/update)`, matched by the `02:20:00Z` line in `process.log`).

**Chronological order:**

| Order | Time (UTC) | ID | Event |
|-------|-----------|----|-------|
| 1 | 02:14:07–02:14:52 | **E3** | brute-force failed passwords |
| 2 | 02:14:55 | **E1** | successful login |
| 3 | 02:16:30 | **E5** | tool download + chmod + run |
| 4 | 02:17:10 | **E4** | cron persistence installed |
| 5 | 02:19:44 | **E2** | customers.csv downloaded |
| 6 | 02:20:00 | **E6** | cron fires the implant |

```bash
python3 check.py timeline E3,E1,E5,E4,E2,E6
# [PASS] timeline order is correct: E3,E1,E5,E4,E2,E6
```

**Dead end worth knowing:** sorting *within* one file is not enough — `customers.csv` (E2, in
`app_access.log`) happens *after* the cron install (E4, in `syslog`) even though they are in different
files. You must merge sources on time.

## Exercise 2 — Classify each event

Reasoning per event (IR phase uses the lab's rule: *detection* = an indicator you detect/scope,
*containment* = active access to cut, *eradication* = an artifact to remove):

| ID | ATT&CK | Why that technique | IR phase | Why that phase |
|----|--------|--------------------|----------|----------------|
| E3 | **T1110** Brute Force | many failed auths from one source | **detection** | it is the indicator that first reveals the intrusion |
| E1 | **T1078** Valid Accounts | a *successful* login reusing a real account | **containment** | it is the attacker's live access you must cut |
| E5 | **T1059** Command and Scripting Interpreter | a downloaded tool is executed (also T1105 Ingress Tool Transfer) | **eradication** | the implant is an artifact to remove |
| E4 | **T1053.003** Scheduled Task/Job: Cron | a crontab entry is installed | **eradication** | persistence to remove |
| E2 | **T1005** Data from Local System | a sensitive local file is read/downloaded | **detection** | impact you scope while analysing |
| E6 | **T1053.003** Scheduled Task/Job: Cron | the cron job executes the implant | **eradication** | same persistence mechanism, must be removed |

```bash
python3 check.py map E3 detection T1110
python3 check.py map E1 containment T1078
python3 check.py map E5 eradication T1059
python3 check.py map E4 eradication T1053.003
python3 check.py map E2 detection T1005
python3 check.py map E6 eradication T1053
# each prints [PASS]
```

**Note on judgement:** E1 could also be argued as *Detection & Analysis* (you detect the login) — the
grader scores it as **containment** because the *action it demands of a responder* is to cut access. The
grader accepts either `T1053` or `T1053.003` for E4/E6 (it grades the base technique). The IR-phase
labelling is a teaching simplification; in a real report you would note that detection/analysis touches
every event.

## Exercise 3 — Build and tune a brute-force detection

**First signal (grep):** count failures per source IP.

```bash
grep "Failed password" telemetry/auth.log | grep -oE "from [0-9.]+" | sort | uniq -c | sort -rn
#   9 from 203.0.113.37
#   1 from 198.51.100.24
#   1 from 198.51.100.77
```

`203.0.113.37` has 9 failures (8 for `webadmin` plus one `invalid user admin` from the same IP); the
legitimate users each had a single failure before a correct password. That gap is what you tune around.

**The detection.** Match the failed-login lines, capture the IP, require a threshold *and* a later
success from the same IP:

```bash
python3 check.py detect --regex 'Failed password for .* from (?P<ip>\d+\.\d+\.\d+\.\d+)' --threshold 5
# ...
# [PASS] brute-force-then-success detected from: 203.0.113.37
#        marker recovered -> FLAG-SEC100-M25-BRUTEFORCE-3F9A21
```

Any equivalent regex works, e.g. `Failed password .* from ([0-9.]+)` (group 1) or a tighter
`Failed password for \S+ from (?P<ip>\d+\.\d+\.\d+\.\d+) port`.

**Tuning.** A threshold of **5** is a good middle: well below the attacker's 9, well above the legitimate
users' 1. Push it too high and you miss the attack:

```bash
python3 check.py detect --regex 'Failed password for .* from (?P<ip>\d+\.\d+\.\d+\.\d+)' --threshold 20
# [FAIL] no IP reached the threshold of 20.   <- false negative
```

Set it to `1` and every normal fat-fingered login would qualify as "brute force" — alert fatigue (false
positives). In production you would also bound it to a **time window** (e.g. "N failures in 60 s") so a
handful of failures spread over a day does not trip it. The detection you keep: *"≥5 failed SSH auths
from one source IP within a short window, followed by a success from that IP."* (ATT&CK T1110.)

**Equivalent pure-Python detector** (what the grader does internally), for your notes:

```python
import re, collections
fails = collections.Counter(); ok = set()
for line in open("telemetry/auth.log"):
    m = re.search(r"Failed password for .* from (\d+\.\d+\.\d+\.\d+)", line)
    if m: fails[m.group(1)] += 1
    a = re.search(r"Accepted password for \S+ from (\d+\.\d+\.\d+\.\d+)", line)
    if a: ok.add(a.group(1))
print([ip for ip, n in fails.items() if n >= 5 and ip in ok])   # ['203.0.113.37']
```

## Exercise 4 — Containment & eradication plan

A model `my_playbook.md` (abridged to the graded points):

- **Summary:** `webadmin` on `webserver` compromised via SSH brute force (203.0.113.37) at 02:14 UTC;
  attacker ran an implant from `/tmp`, installed cron persistence, and downloaded `customers.csv`.
  Severity **high** (sensitive-data access + persistence).
- **Detection & Analysis:** timeline E3→E1→E5→E4→E2→E6 with evidence (`auth.log`, `process.log`,
  `syslog`, `webadmin.crontab`, `app_access.log`) and ATT&CK IDs from Exercise 2. Entry point: weak
  `webadmin` SSH password.
- **Containment (first, and before eradication):** disable/lock the `webadmin` account and kill its SSH
  session (session opened by pid 2088); block `203.0.113.37` at the firewall; isolate the host's network
  rather than powering it off (preserve RAM).
- **Preserve evidence (before deleting anything):** copy the logs and the `/tmp/.cache/update` implant to
  evidence storage and hash them —
  `sha256sum telemetry/*.log telemetry/webadmin.crontab > evidence.sha256` — and record who/when (chain
  of custody).
- **Eradication (remove *every* foothold):**
  1. the implant `/tmp/.cache/update` (T1059),
  2. the cron entry `*/10 * * * * /tmp/.cache/update` in `webadmin`'s crontab (T1053.003),
  3. reset/rotate the `webadmin` credential and review for any other accounts the attacker touched.
  Removing only the implant but leaving cron (or vice-versa) lets the attacker return.
- **Recovery:** restore from known-good, re-enable the account with a strong credential + MFA/key-only
  SSH, return to service under heightened monitoring.
- **Lessons Learned → new detection:** ship the Exercise 3 brute-force rule; add file-integrity
  monitoring on cron directories and alerting on execution from `/tmp`.

**Common mistakes:** eradicating before preserving; forgetting the cron entry because the implant was the
obvious artifact; not resetting the abused credential (so the attacker just logs back in).

## Exercise 5 — Threat hunt for persistence

**Hypothesis:** *"If the attacker established persistence with a scheduled task (T1053.003), I will see a
cron entry — probably pointing at a binary in a hidden or temporary directory — in a user crontab."*

**Test:**

```bash
grep -vE "^\s*#" telemetry/webadmin.crontab
# */10 * * * * /tmp/.cache/update
```

**Result:** confirmed. The job runs every 10 minutes and points at `/tmp/.cache/update` — a world-writable
*and* hidden (`.cache`) path, which no legitimate scheduled job should use. Maps to **T1053.003**
(Scheduled Task/Job: Cron) and cross-checks against events **E4/E6** from Exercise 2. In a real hunt this
both opens an incident and becomes a standing detection: "alert on cron entries whose command path is
under `/tmp`, `/dev/shm`, or a hidden directory."

## Exercise 6 — One-page incident brief (model)

```
INCIDENT BRIEF — webserver — 2025-11-03
Summary: webadmin SSH-brute-forced from 203.0.113.37 at 02:14 UTC; attacker ran a /tmp implant,
         added cron persistence, and downloaded customers.csv. Severity: HIGH.
Timeline (UTC): 02:14:07-52 brute force (E3,T1110) -> 02:14:55 login (E1,T1078) ->
         02:16:30 implant pulled+run (E5,T1059/T1105) -> 02:17:10 cron persistence (E4,T1053.003) ->
         02:19:44 customers.csv downloaded (E2,T1005) -> 02:20:00 cron fires implant (E6,T1053.003).
Root cause: weak password on the webadmin SSH account; no lockout/MFA.
Scope/impact: one host; one account; sensitive file customers.csv (184 KB) accessed.
Actions: CONTAIN (lock webadmin, kill session, block 203.0.113.37, isolate host) ->
         PRESERVE (copy+SHA-256 logs & implant) -> ERADICATE (remove implant + cron + reset creds) ->
         RECOVER (restore known-good, MFA/key-only SSH, heightened monitoring).
New detection (shipping): >=5 failed SSH auths from one source IP in a short window followed by a
         success -> alert (T1110). Regex:  Failed password for .* from (?P<ip>\d+\.\d+\.\d+\.\d+)
         threshold 5.  Verified: check.py detect ... --threshold 5 => [PASS].
```

Any brief covering summary, timeline (matching `check.py timeline`), root cause, scope, phased actions,
and the verified new detection is a pass.

---

## Self-check quiz

1. List the six phases of the incident response lifecycle (NIST/SANS) in order.
2. Why must you **contain before you eradicate**, and what evidence are you most at risk of destroying if
   you "contain" by powering a host off?
3. What is the difference between an **event**, an **alert**, and an **incident**?
4. In one sentence each, define **detection engineering** and **detection-as-code**.
5. Give the five key log **data sources** and one thing each is good for.
6. What is the **order of volatility**, and why does it drive the order you collect evidence in?
7. What is a **chain of custody**, and how do cryptographic hashes support it?
8. Write a testable **threat-hunting hypothesis** for cron persistence (T1053.003).
9. A brute-force detection firing on *every* failed login is useless. Name the two error types you are
   balancing when you tune it, and which one a threshold that is too **high** causes.
10. What is **purple teaming**, and how does it feed the "Preparation" phase of the loop?

### Answers

1. **Preparation → Detection & Analysis → Containment → Eradication → Recovery → Post-Incident (Lessons
   Learned).** (NIST folds Containment/Eradication/Recovery into one phase; SANS "PICERL" lists them
   separately — same content.)
2. Containment stops the damage spreading while **evidence is still intact**; if you eradicate first you
   may destroy the only copy of the evidence. Powering a host off destroys everything in **RAM** (running
   processes, network connections, in-memory malware) — the most volatile evidence. Isolate the network
   instead.
3. An **event** is anything that happens (a login, a packet). An **alert** is a signal that an event
   *might* be malicious. An **incident** is a confirmed (or strongly suspected) event that actually or
   potentially harms confidentiality, integrity, or availability. Not every alert is an incident; not
   every incident began with an alert.
4. **Detection engineering** is the discipline of turning attacker TTPs into reliable, tested detections
   (rules/queries) over your telemetry. **Detection-as-code** means managing those detections like
   software — version-controlled, peer-reviewed, and tested against sample data before deployment.
5. **Endpoint** (process/host activity — execution, persistence); **Network** (flows/DNS/proxy — C2,
   lateral movement, exfil); **Authentication** (logins/MFA — brute force, valid-account abuse);
   **Cloud** (CloudTrail/Activity logs — control-plane/IAM abuse); **Application** (web/app/DB logs —
   data access, injection).
6. The **order of volatility** is collecting the most fleeting evidence first (registers/cache → RAM →
   disk → remote logs → backups) because volatile data vanishes soonest; collecting in that order
   preserves what you would otherwise lose while you work on the durable stuff.
7. A **chain of custody** is a documented, unbroken record of who collected/handled each piece of evidence,
   when, and from where. **Hashes** (e.g. SHA-256) taken at collection let you prove later that the
   evidence was not altered — recompute the hash and compare.
8. For example: *"If an attacker persisted via cron (T1053.003), I will see entries in user crontabs
   whose command path is in a temporary or hidden directory such as `/tmp` or `/dev/shm`."* (Specific and
   testable against the crontab/cron logs.)
9. You balance **false positives** (noise/alert fatigue) against **false negatives** (missed attacks). A
   threshold set too **high** causes **false negatives** — the real brute force slips under the bar.
10. **Purple teaming** is red and blue working together: red safely emulates a specific ATT&CK technique
    while blue checks whether logging captured it and the detection fired. The **gaps** it exposes become
    new log sources and new/tuned detections — i.e. they feed straight back into **Preparation**, closing
    the defensive loop.
