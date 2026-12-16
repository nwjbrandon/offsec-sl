# Persistence triage worksheet — SOC-200 Module 06

Fill this in as you work the lab. Use UTC for every timestamp. Keep a clean copy before you start so
you can reset. Do not open `answers/` until the worksheet is complete.

Analyst: ____________________    Date (UTC): ____________________    Host: WS01

## ASEP inventory (one row per autostart entry you find — benign and malicious)

| # | Store (Run/Startup/Task/Service/WMI/IFEO/COM) | Entry name | Target / action it runs | Writer (Image) | Technique ID | In baseline? (Y/N) | Verdict (benign / persistence) |
|---|-----------------------------------------------|------------|-------------------------|----------------|--------------|--------------------|--------------------------------|
| 1 |                                               |            |                         |                |              |                    |                                |
| 2 |                                               |            |                         |                |              |                    |                                |
| 3 |                                               |            |                         |                |              |                    |                                |
| 4 |                                               |            |                         |                |              |                    |                                |
| 5 |                                               |            |                         |                |              |                    |                                |
| 6 |                                               |            |                         |                |              |                    |                                |
| 7 |                                               |            |                         |                |              |                    |                                |
| 8 |                                               |            |                         |                |              |                    |                                |

## Exercise answers

- **Ex.1 (verify sources):** which telemetry proves each store is being logged? Run keys=____  Startup=____
  Tasks=____  Services=____  WMI=____  (name the EID + channel/config rule for each)
- **Ex.2 (baseline diff):** entries present in `current` but NOT in `baseline` = ____________________
- **Ex.3 (read the action, not the name):** task `\MicrosoftEdgeUpdateTaskMachineCore` really runs: ____
  — benign or persistence, and why: ____
- **Ex.4 (join write to writer):** the Run value `OneDriveSync` was written by PID ____, whose parent
  chain is ____ → ____ → ____ (root). Benign or incident, and why: ____
- **Ex.5 (the silent store):** which persistence item raised **no** 7045/4697, and where is it visible
  instead? ____________________
- **Ex.6 (WMI):** the three objects of the subscription are filter=____  consumer=____ (type ____)
  binding ties them with EIDs ____/____/____

## Ex.7 — Capstone persistence timeline

| UTC time | Store | Technique ID | Entry / action (one line) | Writer / creator |
|----------|-------|--------------|---------------------------|------------------|
|          |       |              |                           |                  |

**How many distinct persistence mechanisms did the attacker plant?** ____

**Which single mechanism is the stealthiest (leaves nothing in Run keys / Task store), and why?** ____

**One control that would have blocked or surfaced the most mechanisms:** ____________________
