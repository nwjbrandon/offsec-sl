# Triage worksheet — AD Persistence (your deliverable)

Fill this in as you work the exercises. A cell is complete only when it names **both the ATT&CK technique
ID and the exact telemetry (EID + field/line)**. Times in UTC. Do not open `answers/` until this is done.

## Ex 1 — Visibility

| Event group | Required audit subcategory | SACL needed? | Blind if off |
|-------------|----------------------------|--------------|--------------|
| 4662 (DCSync) |  |  |  |
| 4768 / 4769 (Kerberos) |  |  |  |
| 5136 / 5137 (DS changes) |  |  |  |
| 4780 (AdminSDHolder) |  |  |  |

One-liner — what do all four have in common about *where* they are logged? __________________________

## Ex 2 — DCSync vs. replication

- Malicious 4662: actor = ________ time = ________ GUID(s) = ________ technique = ________
- Benign 4662 events (and why): ____________________________________________________________

## Ex 3 — Golden ticket

- Event: ________  three anomalies: (1) ________ (2) ________ (3) ________  technique = ________
- Benign contrast (`alice`): ______________________________________________________________

## Ex 4 — Silver ticket

- Member-server logon: ________  missing DC event: ________  technique = ________  why silent: ______

## Ex 5 — ACL changes

| 5136 target | What attacker gained | Technique | Why it survives membership cleanup |
|-------------|----------------------|-----------|-------------------------------------|
| domain head |  |  |  |
| AdminSDHolder |  |  |  |

## Ex 6 — DCShadow

- 4742: ________  5137: ________  giveaway (SPNs / object class) = ________  technique = ________
- Why the pushed change evades ordinary 5136 auditing: ____________________________________

## Ex 7 — Capstone timeline

| UTC | Primitive | Technique | Creating EID | Actor |
|-----|-----------|-----------|--------------|-------|
|     |           |           |              |       |

- Chain (ACL grant → DCSync → golden ticket): ____________________________________________
- Distinct primitives count: ______  weakest log-based detection: ______ (why: __________)
- Single most effective control: ______________________  reasoning: ______________________
