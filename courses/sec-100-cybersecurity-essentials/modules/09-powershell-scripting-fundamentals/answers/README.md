# Answers: PowerShell Scripting Fundamentals

Course: SEC-100 (Cybersecurity Essentials) · Module 09 · Level 100

Worked solutions for every exercise in `../lab/`. Each shows the pipeline, the expected output, the
reasoning, and the traps worth knowing. Start the session first:

```bash
docker compose run --rm pwsh      # from the lab/ directory → prompt PS /work>
```

All paths below are relative to `/work` inside the container.

---

## Exercise 1 — Discover the data

**Solution:**

```powershell
PS /work> Import-Csv data/processes.csv | Get-Member

   TypeName: System.Management.Automation.PSCustomObject
Name     MemberType   Definition
----     ----------   ----------
Company  NoteProperty string Company=Microsoft Corporation
CPU      NoteProperty string CPU=0
Id       NoteProperty string Id=4
Name     NoteProperty string Name=System
Note     NoteProperty string Note=
Path     NoteProperty string Path=
WS_MB    NoteProperty string WS_MB=2
...

PS /work> Import-Csv data/processes.csv |
            Where-Object { $_.Name -eq 'orientation' } |
            Select-Object -ExpandProperty Note
FLAG{get_member_discovery}
```

**Reasoning:** `Get-Member` reads the type flowing down the pipe. Every column becomes a
`NoteProperty`, and crucially the `Definition` column shows each is a **string** (`string WS_MB=2`) —
the fact that drives Exercises 3 and 4. `-ExpandProperty Note` prints the bare value rather than a
one-column table.

**Flag:** `FLAG{get_member_discovery}`

---

## Exercise 2 — Filter with Where-Object

**Solution:**

```powershell
PS /work> Import-Csv data/processes.csv |
            Where-Object { $_.Company -eq 'Unknown' } |
            Select-Object Name, Id, Path, Note

Name          Id   Path                                                   Note
----          --   ----                                                   ----
update_helper 6666 C:\Users\jsmith\AppData\Local\Temp\update_helper.exe   FLAG{where_object_filter}
```

**Reasoning:** one process has `Company = Unknown` and runs from a per-user `\Temp\` path — two classic
tells of something that does not belong. Note the `Name` (`update_helper`) and `Id` (`6666`) for the
capstone.

**Dead end:** writing `Where-Object { Company -eq 'Unknown' }` (no `$_.`) matches nothing and prints
nothing — PowerShell treats the bare word as a command/expression, not the current object's property.

**Flag:** `FLAG{where_object_filter}`

---

## Exercise 3 — Sort by memory, mind the type

**Solution:**

```powershell
PS /work> Import-Csv data/processes.csv |
            Sort-Object { [int]$_.WS_MB } -Descending |
            Select-Object -First 1 |
            Select-Object -ExpandProperty Note
FLAG{sort_descending_top1}
```

The top row is `analytics` at `WS_MB = 2048`.

**Reasoning / the planted trap:** `Import-Csv` returns strings, so the naive

```powershell
PS /work> Import-Csv data/processes.csv | Sort-Object WS_MB -Descending | Select-Object -First 1
```

sorts **alphabetically**: `"820"` sorts *above* `"2048"` because the character `'8'` is greater than
`'2'`. That would hand you `chrome`'s (empty) `Note`, not the flag. Casting the sort key to `[int]`
(`Sort-Object { [int]$_.WS_MB }`) sorts numerically and gives `analytics`. This is the single most
important types lesson in the module.

**Flag:** `FLAG{sort_descending_top1}`

---

## Exercise 4 — Compute with Select-Object / Measure-Object

**Task A — count Microsoft-published processes:**

```powershell
PS /work> (Import-Csv data/processes.csv |
            Where-Object { $_.Company -eq 'Microsoft Corporation' } |
            Measure-Object).Count
6
```

**Task B — total working-set memory:**

```powershell
PS /work> Import-Csv data/processes.csv |
            Select-Object @{Name='MB'; Expression={ [int]$_.WS_MB }} |
            Measure-Object MB -Sum |
            Select-Object -ExpandProperty Sum
4435
```

**Reasoning:** Task A filters then counts with `Measure-Object` (its `.Count`). Task B must sum
*numbers*: the calculated property `@{Name='MB';Expression={[int]$_.WS_MB}}` builds a numeric column,
and `Measure-Object MB -Sum` adds it. Summing the raw string column would fail or concatenate — the
same string-vs-number issue as Exercise 3.

**Dead end:** `Measure-Object WS_MB -Sum` directly on the imported objects errors or mis-sums, because
`WS_MB` is text.

**Expected values:** **6** and **4435**.

---

## Exercise 5 — Parse the transcript and decode the command

**Solution:**

```powershell
PS /work> Select-String -Path data/pwsh-transcript.log -Pattern 'EncodedCommand'

data/pwsh-transcript.log:16:PS C:\Users\svc_report> powershell.exe -nop -w hidden -ExecutionPolicy Bypass -EncodedCommand RkxBR3tiYXNlNjRfZGVjb2RlZF9jbWR9

PS /work> $line = Select-String -Path data/pwsh-transcript.log -Pattern 'EncodedCommand (\S+)'
PS /work> $b64  = $line.Matches.Groups[1].Value
PS /work> $b64
RkxBR3tiYXNlNjRfZGVjb2RlZF9jbWR9

PS /work> [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($b64))
FLAG{base64_decoded_cmd}
```

**Reasoning:** `Select-String` is `grep` that returns **match objects**, so the regex capture group
`(\S+)` after `EncodedCommand` is available as `$line.Matches.Groups[1].Value` — no manual string
slicing. `[Convert]::FromBase64String` turns the base64 text into bytes and
`[Text.Encoding]::UTF8.GetString` renders them. (Real `-EncodedCommand` payloads are UTF-16LE base64 —
you would use `[Text.Encoding]::Unicode` there; this lab uses UTF-8 to keep the decode simple.)

**Flag:** `FLAG{base64_decoded_cmd}`

---

## Exercise 6 — Group the event log

**Task A — noisiest failed-logon account:**

```powershell
PS /work> Import-Csv data/winevents.csv |
            Where-Object { $_.Id -eq 4625 } |
            Group-Object Account |
            Sort-Object Count -Descending |
            Select-Object Count, Name -First 3

Count Name
----- ----
    6 svc_report
    3 administrator
    2 jsmith

PS /work> Import-Csv data/winevents.csv |
            Where-Object { $_.Id -eq 4625 -and $_.Account -eq 'svc_report' } |
            Select-Object -ExpandProperty SourceIp -Unique
10.10.14.7
```

**Task B — the Script Block Logging (4104) record:**

```powershell
PS /work> Import-Csv data/winevents.csv |
            Where-Object { $_.Id -eq 4104 } |
            Select-Object -ExpandProperty Message
ScriptBlock logging captured: Write-Output FLAG{group_object_hunt}
```

**Reasoning:** `Group-Object Account` buckets the 4625 events and reports a `Count` per account;
sorting by `Count` surfaces `svc_report` with **6** failures, all from **10.10.14.7** — a textbook
brute-force signature. Event ID **4104** is the Script Block Logging record the content section
highlighted as the SOC's best PowerShell telemetry.

**Flag:** `FLAG{group_object_hunt}` (plus: account `svc_report`, 6 failures, source `10.10.14.7`).

---

## Exercise 7 — Write a reusable function

**Solution:**

```powershell
function Get-SuspiciousProcess {
    param([Parameter(Mandatory)][string]$Path)
    Import-Csv $Path | Where-Object {
        [string]::IsNullOrWhiteSpace($_.Company) -or $_.Path -like '*\Public\*'
    }
}

PS /work> Get-SuspiciousProcess -Path data/processes.csv |
            Select-Object Name, Id, Company, Path, Note | Format-List

Name    : beacon
Id      : 9999
Company :
Path    : C:\Users\Public\beacon.exe
Note    : FLAG{function_filters_cleanly}
```

**Reasoning:** the function wraps the filter as a named, parameterised command.
`[string]::IsNullOrWhiteSpace($_.Company)` catches the row whose `Company` is blank, and
`$_.Path -like '*\Public\*'` catches anything running from the world-writable Public directory — here
both describe the one `beacon` row. `[Parameter(Mandatory)]` makes PowerShell prompt if `-Path` is
omitted. Note this is a *different* suspicious process from Exercise 2 (`update_helper` has
`Company = Unknown`, not blank, and a `\Temp\` path, so the function correctly does **not** return it).

You can equally save the body as `analyze.ps1` and run `./analyze.ps1 -Path data/processes.csv`.

**Flag:** `FLAG{function_filters_cleanly}`

---

## Exercise 8 — Capstone: chain the two datasets

**Solution:**

```powershell
PS /work> Import-Csv data/winevents.csv |
            Where-Object { $_.Id -eq 4688 -and $_.Account -eq 'svc_report' } |
            Select-Object -ExpandProperty Message
A new process was created update_helper.exe marker FLAG{capstone_pipeline_chain}

# Confirm the created executable is the suspicious process from Exercise 2:
PS /work> Import-Csv data/processes.csv |
            Where-Object { $_.Name -eq 'update_helper' } |
            Select-Object Name, Company, Path

Name          Company Path
----          ------- ----
update_helper Unknown C:\Users\jsmith\AppData\Local\Temp\update_helper.exe
```

**Reasoning:** the whole module comes together here. Grouping (Ex. 6) identified `svc_report` as the
compromised account; filtering its process-creation event (4688) reveals it launched
`update_helper.exe` — which the host inventory (Ex. 2) already flagged as the `Unknown`-vendor process
running from a `\Temp\` path. One account, one process, two data sources, cross-referenced entirely
through the object pipeline. That is the day-to-day motion of both a SOC analyst and a pentester
triaging a host.

**Flag:** `FLAG{capstone_pipeline_chain}`

---

## Flag summary

| # | Success marker |
|---|----------------|
| 1 | `FLAG{get_member_discovery}` |
| 2 | `FLAG{where_object_filter}` |
| 3 | `FLAG{sort_descending_top1}` |
| 4 | `6` Microsoft processes; total `4435` MB |
| 5 | `FLAG{base64_decoded_cmd}` |
| 6 | `FLAG{group_object_hunt}` (svc_report, 6 failures, 10.10.14.7) |
| 7 | `FLAG{function_filters_cleanly}` |
| 8 | `FLAG{capstone_pipeline_chain}` |

---

## Self-check quiz

Answers are at the end. Try to answer before scrolling.

1. What does the `Verb-Noun` convention tell you about a command named `Stop-Service`, and how could
   you list every approved verb?
2. In one sentence, what is the single most important difference between a Bash pipe and a PowerShell
   pipe?
3. You pipe `Get-Process` into something to find out whether a process object has a `Path` property.
   Which cmdlet do you use?
4. `Import-Csv` returns a numeric-looking column `WS_MB`. Why does `Sort-Object WS_MB` give the wrong
   order, and how do you fix it?
5. What is the difference between `Select-Object Note` and `Select-Object -ExpandProperty Note`?
6. Which cmdlet answers "which account has the most failed logons?", and what property does it give you
   to rank them by?
7. True or false: setting the ExecutionPolicy to `Restricted` prevents an attacker from running
   PowerShell code on the host. Explain.
8. Which Windows event ID records the de-obfuscated contents of a script block, and why is it the most
   valuable PowerShell log for a SOC analyst?
9. Why can this entire lab run on Linux or macOS with no Windows machine, yet the content still talks
   about `Get-WinEvent` and the registry?
10. Write a one-line pipeline that returns the `Id` of every process using more than 100 MB
    (`WS_MB`), as numbers.

### Quiz answers

1. The verb `Stop` acts on the noun `Service`, so it stops a Windows service — you can often guess a
   cmdlet's name from the pattern. `Get-Verb` lists the approved verbs.
2. A Bash pipe carries **text** that the next command must re-parse; a PowerShell pipe carries
   structured **objects** with named properties and methods.
3. `Get-Member` — `Get-Process | Get-Member` lists the properties (including `Path`) and methods.
4. Because `Import-Csv` makes every field a **string**, so `WS_MB` sorts alphabetically ("820" above
   "2048"). Fix it by sorting on a numeric key: `Sort-Object { [int]$_.WS_MB }`.
5. `Select-Object Note` returns an **object** with a single `Note` property (a one-column table);
   `-ExpandProperty Note` returns the bare **value** inside that property, which is what you want to
   pipe onward or print.
6. `Group-Object` (e.g. `Group-Object Account`), which gives each bucket a `Count` property to sort by.
7. **False.** ExecutionPolicy only governs whether `.ps1` *files* run and is a guard against accidental
   execution; it is trivially bypassed (paste the code at the prompt, pipe it in, or use
   `-ExecutionPolicy Bypass`). Microsoft explicitly documents it as *not* a security boundary.
8. Event ID **4104** (Script Block Logging), in the *Microsoft-Windows-PowerShell/Operational* log. It
   records the actual code the engine is about to run — after any decoding/de-obfuscation — so it
   defeats base64 and most obfuscation tricks.
9. Because PowerShell Core (`pwsh`) is open-source and cross-platform: the **language and object
   pipeline** run everywhere, while Windows-only providers like `Get-WinEvent`, `Get-LocalUser`, and
   the `HKLM:`/`HKCU:` registry drives exist only on Windows. The lab supplies that Windows data as
   files so the pipeline skills transfer.
10. `Import-Csv data/processes.csv | Where-Object { [int]$_.WS_MB -gt 100 } | Select-Object -ExpandProperty Id`
