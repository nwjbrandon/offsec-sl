# Lab: PowerShell Scripting Fundamentals

Course: SEC-100 (Cybersecurity Essentials) · Module 09 · Level 100

## Goal

Get comfortable driving PowerShell's **object pipeline** by hand. You will discover cmdlets with
`Get-Member`, filter and sort data, cast strings to numbers, parse a log, decode an encoded command,
group failed-logon events to find a brute-force source, write a small reusable function, and finally
chain several skills across two datasets. Each exercise ends with a measurable success condition — a
planted `FLAG{...}` string, or a specific computed value. There are **seven flags** plus one computed
checkpoint.

Everything runs inside one pinned PowerShell **container**. PowerShell Core (`pwsh`) is cross-platform,
so this works the same on Linux, macOS, or Windows — **no Windows VM required.** The Windows-only data
(processes, event log, transcript) is supplied as files so the pipeline skills transfer exactly.

## Requirements

- Docker with the Compose plugin (`docker compose version`).
- ~500 MB disk for the image; it is pulled from Microsoft's registry on first run (one-time internet
  access). After that the lab is fully offline.
- A terminal. Nothing listens on the network and only a read-only data directory is mounted.

You do **not** need the answers to solve these; everything is covered in `content.md` plus the hints
below.

## Topology

```
     your host                         Docker
  ┌────────────────┐          ┌───────────────────────────────────┐
  │ terminal       │   run    │ container: sec100-m09-pwsh          │
  │  docker        │─────────▶│  mcr.microsoft.com/powershell:7.4   │
  │  compose run   │          │  pwsh prompt at  PS /work>          │
  └────────────────┘          │  /work/data  (read-only)            │
                              │    processes.csv                    │
                              │    winevents.csv                    │
                              │    pwsh-transcript.log              │
                              │  no published ports                 │
                              └───────────────────────────────────┘
```

## Setup

From this `lab/` directory, start an interactive PowerShell session in the container:

```bash
docker compose run --rm pwsh
```

You should land at a `PS /work>` prompt. Confirm the data is there:

```powershell
Get-ChildItem data
Import-Csv data/processes.csv | Select-Object -First 2
```

The `data/` directory is mounted **read-only**, so you cannot damage the provided files. Any scripts
you write inside the container live only for that session (it is started with `--rm`); that is fine for
these exercises. Type `exit` to leave.

Tip: `Get-Help <cmdlet> -Examples` and `<pipeline> | Get-Member` are your friends throughout.

---

## Exercises

Work in order; the last one builds on the earlier skills. Record each flag as you find it.

### Exercise 1 — Discover the data (easy)

You are handed `data/processes.csv` with no documentation. Before filtering anything, learn its shape.

- **Task:** import the CSV, use `Get-Member` to list the column names (properties), then find the single
  process named `orientation` and read its `Note` field.
- **Hint:** `Import-Csv data/processes.csv | Get-Member` shows the properties. Then `Where-Object` on
  `Name`, and `Select-Object -ExpandProperty Note` to print just the value.
- **Success:** you retrieve `FLAG{get_member_discovery}`.

### Exercise 2 — Filter with Where-Object (easy)

Exactly one process in the table is published by an unknown vendor — its `Company` column is literally
`Unknown`. That is the suspicious one.

- **Task:** filter the processes to the one whose `Company` equals `Unknown`, and read its `Note`.
- **Hint:** `Where-Object { $_.Company -eq 'Unknown' }`. Remember the `$_.` — `Company -eq ...` on its
  own refers to nothing.
- **Success:** you retrieve `FLAG{where_object_filter}`. (Also note that process's `Id` and `Path` —
  you will want them in Exercise 8.)

### Exercise 3 — Sort by memory, mind the type (medium)

Find the single process using the most memory. The memory column is `WS_MB`.

- **Task:** sort the processes by `WS_MB` in descending order, take the top one, and read its `Note`.
- **Hint:** `Import-Csv` returns every field as a **string**, so a plain `Sort-Object WS_MB` sorts
  *alphabetically* and gives the wrong row (a value like `820` would sort above `2048`). Sort on a
  numeric key instead: `Sort-Object { [int]$_.WS_MB } -Descending`.
- **Success:** you retrieve `FLAG{sort_descending_top1}`. If you got a flag that is not this one, you
  hit the string-sort trap — re-read the hint.

### Exercise 4 — Compute with Select-Object / Measure-Object (medium)

No flag here — two exact numbers that prove you can aggregate.

- **Task A:** count how many processes are published by `Microsoft Corporation`.
- **Task B:** compute the **total** `WS_MB` across *all* processes. You will need a calculated property
  or a cast so the values are summed as numbers, not concatenated as text.
- **Hint:** Task A — `Where-Object` then `Measure-Object` (read its `Count`). Task B —
  `Select-Object @{Name='MB';Expression={[int]$_.WS_MB}}` piped to `Measure-Object MB -Sum`.
- **Success:** Task A returns **6**; Task B returns a total of **4435** MB. Both must match exactly.

### Exercise 5 — Parse the transcript and decode the command (medium)

`data/pwsh-transcript.log` is a captured PowerShell session transcript. One line shows a process being
launched with a hidden, base64 `-EncodedCommand`.

- **Task:** use `Select-String` to find the line containing the encoded command, extract the base64
  string, and decode it to reveal the flag.
- **Hint:** `Select-String -Path data/pwsh-transcript.log -Pattern 'EncodedCommand'`. The token after
  `-EncodedCommand` is base64. Decode it with
  `[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('<token>'))`.
- **Success:** the decoded value is `FLAG{base64_decoded_cmd}`.

### Exercise 6 — Group the event log (medium)

`data/winevents.csv` is an exported slice of a Windows event log. Event ID `4625` is a failed logon.

- **Task A:** group the `4625` events by `Account` and identify which account has the most failures, how
  many, and the `SourceIp` they came from — the signature of a brute-force attempt.
- **Task B:** the same noisy account also produced one PowerShell **Script Block Logging** record
  (Event ID `4104`). Read that event's `Message`.
- **Hint:** Task A — `Where-Object Id -eq 4625 | Group-Object Account | Sort-Object Count -Descending`.
  Task B — `Where-Object Id -eq 4104 | Select-Object -ExpandProperty Message`.
- **Success:** Task A — the account is the one with **6** failures from `10.10.14.7`; Task B gives
  `FLAG{group_object_hunt}`.

### Exercise 7 — Write a reusable function (medium/hard)

Turn a filter into a tool. A process is suspicious here if its `Company` is **blank** *or* its `Path`
runs out of a world-writable `\Public\` directory.

- **Task:** write a function `Get-SuspiciousProcess` that takes a mandatory `-Path` parameter (the CSV
  path), applies that filter, and returns the matching objects. Run it against `data/processes.csv` and
  read the `Note` of the result.
- **Hint:** `function Get-SuspiciousProcess { param([Parameter(Mandatory)][string]$Path) Import-Csv
  $Path | Where-Object { ... } }`. Blank test: `[string]::IsNullOrWhiteSpace($_.Company)`; path test:
  `$_.Path -like '*\Public\*'`.
- **Success:** the function returns exactly one row and you retrieve `FLAG{function_filters_cleanly}`.

### Exercise 8 — Capstone: chain the two datasets (hard)

Tie the host inventory to the event log. In Exercise 2 you found the suspicious process (`Company =
Unknown`). In Exercise 6 you found the noisy account (`svc_report`). Now connect them.

- **Task:** in `data/winevents.csv`, find the **process-creation** event (Event ID `4688`) produced by
  the noisy account. Its `Message` names a created executable **and** carries the final flag. Confirm
  the executable it launched is the same one that appears as the suspicious (`Unknown`-vendor) process
  back in `data/processes.csv`.
- **Hint:** `Import-Csv data/winevents.csv | Where-Object { $_.Id -eq 4688 -and $_.Account -eq
  'svc_report' } | Select-Object -ExpandProperty Message`. Cross-check the executable name against the
  `update_helper` row from Exercise 2.
- **Success:** you retrieve `FLAG{capstone_pipeline_chain}` and can state which process object in
  `processes.csv` corresponds to the created executable.

---

## Flag checklist

| # | Exercise | Success marker |
|---|----------|----------------|
| 1 | Discover the data | `FLAG{get_member_discovery}` |
| 2 | Filter with Where-Object | `FLAG{where_object_filter}` |
| 3 | Sort by memory (type-aware) | `FLAG{sort_descending_top1}` |
| 4 | Compute with Measure-Object | counts **6** and total **4435** MB (no flag) |
| 5 | Parse + decode the transcript | `FLAG{base64_decoded_cmd}` |
| 6 | Group the event log | account with **6** failures from `10.10.14.7`; `FLAG{group_object_hunt}` |
| 7 | Reusable function | `FLAG{function_filters_cleanly}` |
| 8 | Capstone chain | `FLAG{capstone_pipeline_chain}` |

## Teardown

When you are done:

```bash
exit                         # leave the pwsh prompt (the --rm container is removed automatically)
docker compose down          # remove any lingering container/network for this lab
docker image rm mcr.microsoft.com/powershell:7.4-ubuntu-22.04   # optional: reclaim disk
```

The `data/` directory was mounted read-only and nothing is written to your host, so there is no state
to clean up beyond the container and (optionally) the image.
