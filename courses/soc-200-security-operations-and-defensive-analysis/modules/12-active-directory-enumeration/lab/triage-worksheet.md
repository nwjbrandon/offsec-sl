# Triage worksheet — SOC-200 Module 12 (Active Directory Enumeration)

Fill this in as you work. A success condition is met only when your answer names **both the ATT&CK
technique ID and the exact telemetry (EID + field/line, or LDAP filter)** that justifies it. Record every
timestamp in UTC. Do not open `answers/` until this worksheet is complete.

Analyst: __________  Date (UTC): __________  Track (A VM / B samples): __________

## 1. Visibility check
| Channel | Telemetry source (EID + channel / config) | Blind if OFF |
|---------|-------------------------------------------|--------------|
| LDAP to DC | | |
| SAMR / LSA | | |
| SrvSvc sessions | | |
| Local discovery | | |
| Honey object | | |

## 2. Per-source rate & breadth (LDAP burst)
| Source IP | Account | DS reads in densest 2-min window | Benign (allowlisted)? | Verdict + T-ID |
|-----------|---------|-----------------------------------|-----------------------|----------------|
| | | | | |
| | | | | |

## 3. Named-pipe fan-out (SAMR / session sweep)
| Source IP | Pipe (\samr/\srvsvc/\lsarpc) | Distinct target hosts | Verdict + T-ID |
|-----------|------------------------------|-----------------------|----------------|
| | | | |

## 4. SPN scan
- Filter / command observed: ____________________  Source: __________  T-ID: ______
- Did it emit 4769? (Y/N, why) ____________________

## 5. Honey-object tripwire
- Did a read of `svc_backup_decoy` fire? EID / line: __________  Source: __________  Action: __________

## 6. Join to process / foothold
- Recon source process (4688/Sysmon 1): __________  Parent chain up to foothold: __________

## 7. Capstone timeline (one row per recon action)
| UTC | Channel | T-ID | What was asked | Source | Evidence (EID/filter) |
|-----|---------|------|----------------|--------|-----------------------|
| | | | | | |

- Distinct techniques observed (count): ______
- Is this SharpHound-shaped collection? (justify): ______________________
- Single most effective control that would have blocked/surfaced the most: ______________________
