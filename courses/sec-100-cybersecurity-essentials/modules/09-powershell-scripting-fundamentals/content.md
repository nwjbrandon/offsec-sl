# PowerShell Scripting Fundamentals

Course: SEC-100 (Cybersecurity Essentials) · Module 09 · Level 100 (OSCC-SEC)

**Official description:** *Learn the essentials of PowerShell, a powerful scripting language used for
automating tasks in Windows environments.*

PowerShell is the automation and administration shell that ships with every modern Windows system, and
since PowerShell 6 it is also open-source and cross-platform (the `pwsh` binary runs on Linux and
macOS). It is the first tool a Windows administrator reaches for, the glue behind most Windows tooling,
and — precisely because it is already installed, trusted, and powerful — one of the most heavily used
tools by attackers "living off the land". A security practitioner needs to read it, write it, and
recognise it in a log.

This module is a first, hands-on look. Module 06 covered what Windows *is* (accounts, the registry,
services, event logs); module 08 taught general scripting ideas in Python. Here we learn the one thing
that makes PowerShell different from every shell you have met so far: **it pipes objects, not text.**
Everything else — discovery, filtering, files, the registry, the security-relevant cmdlets — follows
from that single idea. Keep depth introductory: the goal is to be comfortable composing a one-line
pipeline and writing a small reusable function, not to master the language.

Everything in the lab runs in a pinned PowerShell **container**, so you can do every exercise on Linux,
macOS, or Windows without a Windows VM.

---

## Learning objectives

By the end of this module you will be able to:

1. **Explain the PowerShell object model** — the `Verb-Noun` cmdlet naming scheme and why a pipeline
   passes rich .NET *objects* (with properties and methods) instead of plain text.
2. **Discover anything at the prompt** using `Get-Help`, `Get-Command`, and `Get-Member`, so you can
   learn an unfamiliar cmdlet without leaving the shell.
3. **Declare variables and recognise types**, and understand why a value imported from a CSV is a
   *string* until you cast it (`[int]`, `[datetime]`).
4. **Build filtering and shaping pipelines** with `Where-Object`, `Select-Object`, `Sort-Object`,
   `ForEach-Object`, `Group-Object`, and `Measure-Object` to pull one specific answer out of a dataset.
5. **Work with files, text logs, and the registry** using `Get-Content`, `Import-Csv`, `Select-String`,
   and the registry provider (`Get-ItemProperty HKLM:\...`).
6. **Name the security-relevant cmdlets** — `Get-Process`, `Get-Service`, `Get-ChildItem`,
   `Get-WinEvent`, `Get-LocalUser` — and describe remoting and execution policy at a high level.
7. **Explain why PowerShell matters to both defenders and attackers**, why `ExecutionPolicy` is *not* a
   security boundary, and which logging controls (script block logging, transcription) give the blue
   team visibility.

---

## Background

### Why PowerShell literacy matters for security work

PowerShell sits on the fault line between offence and defence. A defender uses it to inventory
processes and services, read the Windows event log, hunt across thousands of hosts, and automate
hardening. An attacker uses the *same* cmdlets, already present and signed by Microsoft, to enumerate a
compromised host, pull credentials, move laterally, and run payloads entirely in memory — a pattern
called **living off the land** (MITRE ATT&CK T1059.001, *Command and Scripting Interpreter: PowerShell*).
Because the tool is dual-use, reading PowerShell fluently is as much a blue-team skill as a red-team
one: the SOC analyst who can parse a script block log and the operator who wrote it are using the same
knowledge from opposite sides.

### Cmdlets and the `Verb-Noun` convention

The basic unit of PowerShell is a **cmdlet** (pronounced "command-let"), a small compiled command named
as `Verb-Noun`: `Get-Process`, `Stop-Service`, `New-Item`, `Set-ItemProperty`. The verbs come from an
approved list (`Get`, `Set`, `New`, `Remove`, `Start`, `Stop`, `Select`, …), so once you know the
pattern you can often *guess* a command's name. `Get-Verb` lists the sanctioned verbs. Cmdlets take
named **parameters** introduced by a dash: `Get-ChildItem -Path C:\ -Recurse`.

Commands you already know still work, because PowerShell defines **aliases** for them: `ls`, `dir`, and
`gci` all resolve to `Get-ChildItem`; `cat`/`gc` to `Get-Content`; `?` to `Where-Object`; `%` to
`ForEach-Object`; `select` to `Select-Object`. Aliases are convenient to type but you should write
scripts with the full cmdlet names so they read clearly and are easy to search for.

### The object pipeline — the one big idea

In Bash (module 05) a pipe carries **text**: each program prints characters, and the next program
re-parses those characters with tools like `cut` and `awk`. PowerShell pipes **objects** — structured
.NET values that carry named **properties** (data) and **methods** (actions). You never have to count
spaces or guess which column is the PID; you ask for the property by name.

```
Bash  (text pipeline)          PowerShell (object pipeline)
──────────────────────         ──────────────────────────────
ps aux | grep sql |            Get-Process | Where-Object Name -eq 'sqlservr' |
  awk '{print $2}'               Select-Object -ExpandProperty Id
  ^ parse column 2 by hand       ^ ask for the Id property by name
```

```
┌───────────────┐   objects    ┌────────────────┐   objects   ┌───────────────┐
│  Get-Process  │ ───────────▶ │  Where-Object  │ ──────────▶ │ Select-Object │
│ (emits Process│  (not text)  │ (keep matches) │             │ (pick fields) │
│   objects)    │              └────────────────┘             └───────────────┘
└───────────────┘
```

Only at the very end does PowerShell *format* the objects into the table you see on screen. Everything
before that is live data. This is why `Get-Member` (below) is so important: it tells you exactly which
properties and methods the objects flowing down the pipe actually have.

### Variables and types

A variable name starts with `$`. PowerShell infers a type but you can also see or force it:

```powershell
$name  = 'analyst'              # a [string]
$count = 42                     # an [int]
$procs = Get-Process            # an array of process objects
$name.GetType().Name            # -> String   (every value is a .NET object)
[int]'2048' + 10                # -> 2058      (cast the string to a number first)
'2048' + 10                     # -> 204810    (string concatenation! a classic bug)
```

The last two lines are the single most common beginner trap, and it bites hardest with imported data:
**`Import-Csv` gives every field as a string.** Sorting or summing a numeric column without first
casting it (`[int]$_.WS_MB`) sorts it *alphabetically* ("820" sorts after "2048" because '8' > '2').
Dates behave the same way — cast with `[datetime]` before comparing them.

### Discovery: Get-Help, Get-Command, Get-Member

You are not expected to memorise cmdlets — you are expected to *discover* them. Three cmdlets make the
shell self-documenting:

- **`Get-Command`** — find cmdlets by name or pattern: `Get-Command *Process*`, `Get-Command -Verb Get
  -Noun *Event*`.
- **`Get-Help`** — read usage and examples: `Get-Help Get-Process -Examples`, `Get-Help Where-Object
  -Full`. (`Update-Help` downloads the full text; `-Online` opens the web page.)
- **`Get-Member`** — the most important of the three: pipe any object into it to list the real
  properties and methods on it. `Get-Process | Get-Member` shows you that a process object has `Id`,
  `Name`, `CPU`, `Path`, and a `Kill()` method — so you know exactly what you can ask for next.

### The security-relevant cmdlets

A small set of `Get-` cmdlets answers most "what is going on with this host?" questions. These are the
ones that show up constantly in both administration and incident response:

| Cmdlet | Answers | Note |
|--------|---------|------|
| `Get-Process` | what is running (PID, CPU, memory, path, company) | alias `ps`/`gps` |
| `Get-Service` | which services exist and their status | `Start-/Stop-/Restart-Service` to act |
| `Get-ChildItem` | files, directories, registry keys, certs… | alias `ls`/`dir`/`gci` |
| `Get-WinEvent` | the Windows event logs (logons, process creation, PowerShell) | Windows only; data is modelled as objects |
| `Get-LocalUser` / `Get-LocalGroupMember` | local accounts and group membership | Windows only |
| `Get-Content` | read a file's lines (text) | alias `cat`/`gc` |
| `Import-Csv` | read a CSV into objects, one per row | fields are strings |

`Get-ChildItem` deserves a second look: because PowerShell exposes many things as *providers*, the same
cmdlet walks the filesystem **and** the registry **and** the certificate store, just by changing the
path: `Get-ChildItem C:\`, `Get-ChildItem HKLM:\SOFTWARE`, `Get-ChildItem Cert:\LocalMachine\My`.

### Working with the registry

The Windows registry is exposed as drives (`HKLM:`, `HKCU:`) you navigate like folders. This matters
for security because autostart and persistence live here:

```powershell
# What runs at every logon? (ASEP / "Run keys" — a classic persistence spot, ATT&CK T1547.001)
Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
Get-ChildItem 'HKLM:\SOFTWARE'                 # sub-keys, like directories
Set-ItemProperty -Path 'HKCU:\...\Run' -Name Updater -Value 'C:\evil.exe'  # how malware persists
```

(The lab runs on Linux, so there is no live registry there; the syntax above is what you would use on
Windows, and the lab substitutes a provided data file so the *pipeline* skills still transfer.)

### Remoting (overview)

**PowerShell Remoting** lets you run commands on other machines, built on WS-Management (WinRM) over
HTTP(S), or over SSH for `pwsh`. The two cmdlets to recognise are `Enter-PSSession -ComputerName host`
(an interactive remote prompt) and `Invoke-Command -ComputerName host -ScriptBlock { Get-Process }`
(run a block on one or many hosts and get objects back). Remoting is how administrators manage a fleet
— and, when an attacker has valid credentials, how they move laterally (ATT&CK T1021.006). You do not
configure remoting in this foundational module; just know what those two cmdlets do.

### Execution policy and script signing — *not* a security boundary

PowerShell has a setting called **ExecutionPolicy** (`Get-ExecutionPolicy`, `Set-ExecutionPolicy`) with
values like `Restricted`, `RemoteSigned`, and `AllSigned`. It governs whether `.ps1` script *files*
run, and whether they must be digitally signed. It is a **safety feature to stop accidental execution,
not a security control**: Microsoft documents it as such. Anyone can bypass it trivially — by pasting
the script's contents into the prompt, by piping it to `Get-Content ... | pwsh`, or with
`-ExecutionPolicy Bypass` on the command line. Treat it as a seatbelt against mistakes, never as a wall
against an attacker. Real control comes from application allow-listing (WDAC/AppLocker) and from
*logging*.

### Why this matters to attackers and defenders — and the logging answer

Because PowerShell is pre-installed, signed, and able to work in memory, it is a favourite for
*fileless* attacks: encoded commands (`-EncodedCommand`), download-and-run cradles, and in-memory
tooling leave little on disk. The defender's counter is **visibility**, and PowerShell can be made to
log its own activity:

- **Script Block Logging** records the actual code that runs — even code that was obfuscated or
  decoded at runtime — to the *Microsoft-Windows-PowerShell/Operational* log as **Event ID 4104**. This
  is the single most valuable PowerShell telemetry for a SOC, because it defeats most obfuscation: the
  engine logs the de-obfuscated block it is about to execute.
- **Module Logging** records pipeline execution details per module (Event ID 4103).
- **Transcription** writes a timestamped text transcript of everything typed and returned in a session
  to a protected directory, giving an after-the-fact record of an interactive session.

All three are enabled via Group Policy (or the registry) and are a standard part of Windows hardening
baselines. The lab includes a (simulated) transcript and a 4104 event so you can practise reading this
telemetry the way a SOC analyst would.

---

## Technique walkthroughs

Try each of these in the lab container as you read. Start the shell with
`docker compose run --rm pwsh` (see `lab/README.md`), which drops you at a `PS />` prompt.

### 1. Discover before you guess (Get-Command / Get-Help / Get-Member)

**What:** learn an unfamiliar area of the shell without a browser.

```powershell
PS /> Get-Command *process*            # which cmdlets touch "process"?
PS /> Get-Help Where-Object -Examples  # how do I actually use it?
PS /> Get-Process | Get-Member         # what properties/methods do these objects have?

   TypeName: System.Diagnostics.Process
Name     MemberType   Definition
----     ----------   ----------
Id       Property     int Id {get;}
Name     Property     string Name {get;}
CPU      ScriptProperty System.Object CPU {get=...}
Kill     Method       void Kill()
```

**Why it works:** cmdlets are self-describing. `Get-Member` reads the type that is actually flowing down
the pipe and lists every member, so you never have to guess a property name — you look it up.

### 2. The object pipeline: filter, pick, sort, count

**What:** the four workhorse cmdlets, shown against live process objects.

```powershell
# Where-Object: keep only the objects that match a condition
PS /> Get-Process | Where-Object { $_.WorkingSet -gt 100MB }

# Select-Object: pick the properties you care about (or -First / -ExpandProperty)
PS /> Get-Process | Select-Object Name, Id, CPU -First 5
PS /> Get-Process | Where-Object Name -eq 'pwsh' | Select-Object -ExpandProperty Id

# Sort-Object: order by a property (numeric! see types)
PS /> Get-Process | Sort-Object CPU -Descending | Select-Object -First 3

# Measure-Object: count / sum / average a property
PS /> Get-Process | Measure-Object                     # Count
PS /> Get-Process | Measure-Object WorkingSet -Sum     # total memory
```

**Why it works:** `$_` is "the current object" as it flows through the pipe. `Where-Object` evaluates
its condition on each object and passes the survivors on; `Select-Object` reshapes them;
`Sort-Object`/`Measure-Object` aggregate. Because these all speak properties, the same pattern works on
*any* objects — processes, services, CSV rows, event-log records.

### 3. ForEach-Object and calculated properties

**What:** run an action on each object, or compute a new value.

```powershell
PS /> 1..5 | ForEach-Object { $_ * $_ }                 # 1 4 9 16 25

# A calculated property fixes the "CSV field is a string" problem:
PS /> Import-Csv data/processes.csv |
        Select-Object Name, @{Name='MB'; Expression={ [int]$_.WS_MB }} |
        Sort-Object MB -Descending | Select-Object -First 1
```

**Why it works:** `ForEach-Object { ... }` runs the block once per object with `$_` bound to it. The
`@{Name=...; Expression={...}}` hashtable defines a *calculated property* — a new column computed on the
fly — here casting the string `WS_MB` to an `[int]` so the sort is numeric.

### 4. Reading files, CSVs, and logs

```powershell
PS /> Get-Content data/pwsh-transcript.log | Select-Object -First 5   # first lines
PS /> Import-Csv data/processes.csv | Get-Member                      # columns as properties
PS /> Select-String -Path data/pwsh-transcript.log -Pattern 'FLAG\{[^}]+\}'
PS /> Select-String -Path data/pwsh-transcript.log -Pattern 'encoded' # grep, but it returns match objects
```

**Why it works:** `Get-Content` streams a file line by line; `Import-Csv` turns each row into an object
whose properties are the header names; `Select-String` is PowerShell's `grep` but it returns **match
objects** (with `LineNumber`, `Line`, and capture groups), not plain text — object pipeline all the way
down.

### 5. Group and rank (Group-Object)

**What:** answer "which value occurs most?" — the core of log triage.

```powershell
PS /> Import-Csv data/winevents.csv |
        Where-Object Id -eq 4625 |              # failed-logon events
        Group-Object Account |                  # bucket by account
        Sort-Object Count -Descending |
        Select-Object Count, Name -First 1       # the noisiest account
```

**Why it works:** `Group-Object` bins objects by a property and reports a `Count` and the `Group`
members per bin. Sorting the groups by `Count` surfaces the outlier — exactly how you spot a
brute-force source in a pile of 4625 events.

### 6. Using .NET types and methods (decode an encoded command)

**What:** every object exposes .NET methods; here we decode a base64 "encoded command" the way an
analyst would.

```powershell
PS /> $b64 = 'RkxBR3tiYXNlNjRfZGVjb2RlZF9jbWR9'
PS /> [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($b64))
FLAG{base64_decoded_cmd}
```

**Why it works:** `[Convert]` and `[Text.Encoding]` are .NET classes you can call directly from
PowerShell. Attackers obfuscate commands with base64 (PowerShell's own `-EncodedCommand` uses UTF-16LE
base64); analysts reverse it with these same primitives.

### 7. Write a small reusable function / script

**What:** package a pipeline so you (or a teammate) can rerun it.

```powershell
function Get-SuspiciousProcess {
    param([Parameter(Mandatory)][string]$Path)
    Import-Csv $Path |
        Where-Object { [string]::IsNullOrWhiteSpace($_.Company) -or $_.Path -like '*\Public\*' }
}

PS /> Get-SuspiciousProcess -Path data/processes.csv | Select-Object Name, Id, Note
```

Or save the body to a `.ps1` file and run it with `./analyze.ps1 -Path data/processes.csv`.

**Why it works:** `function Verb-Noun { param(...) ... }` defines a named, parameterised command that
behaves like a built-in cmdlet — it even participates in the pipeline. `[Parameter(Mandatory)]` forces
the caller to supply `-Path`. This is the step from "typing one-liners" to "building tools".

---

## Tools reference

| Cmdlet | Does | Key parameters / notes | One-line example |
|--------|------|------------------------|------------------|
| `Get-Command` | find cmdlets | `-Verb`, `-Noun`, wildcards | `Get-Command *Event*` |
| `Get-Help` | read docs/examples | `-Examples`, `-Full`, `-Online` | `Get-Help Sort-Object -Examples` |
| `Get-Member` | list an object's properties/methods | pipe an object in | `Get-Process \| Get-Member` |
| `Where-Object` | keep matching objects | `{ $_.Prop -op val }`; alias `?` | `... \| Where-Object { $_.CPU -gt 10 }` |
| `Select-Object` | pick/compute properties | `-First`, `-ExpandProperty`, calc. props | `... \| Select-Object Name,Id -First 3` |
| `Sort-Object` | order objects | `-Descending`, script block key | `... \| Sort-Object { [int]$_.WS_MB }` |
| `ForEach-Object` | act on each object | `{ $_ }`; alias `%` | `1..3 \| ForEach-Object { $_*2 }` |
| `Group-Object` | bin by a property | `.Count`, `.Group` | `... \| Group-Object Account` |
| `Measure-Object` | count/sum/avg | `-Sum`, `-Average`, `-Maximum` | `... \| Measure-Object WS -Sum` |
| `Import-Csv` | CSV → objects | fields are strings | `Import-Csv data.csv` |
| `Get-Content` | read a file | `-TotalCount`, `-Tail`; alias `cat` | `Get-Content app.log -Tail 20` |
| `Select-String` | grep (returns match objects) | `-Pattern`, `-Path`, regex groups | `Select-String -Path f -Pattern 'err'` |
| `Get-Process` | running processes | `.Id .Name .CPU .Path` | `Get-Process pwsh` |
| `Get-Service` | services + status | `Start-/Stop-/Restart-Service` | `Get-Service \| ? Status -eq Running` |
| `Get-ChildItem` | files, registry, certs | `-Recurse`, `-Force`; alias `ls`/`dir` | `Get-ChildItem HKLM:\SOFTWARE` |
| `Get-ItemProperty` | read a registry value / item | `HKLM:` / `HKCU:` paths | `Get-ItemProperty 'HKLM:\...\Run'` |
| `Get-WinEvent` | Windows event logs | `-FilterHashtable`; Windows only | `Get-WinEvent -LogName Security` |
| `Get-LocalUser` | local accounts | `-Name`; Windows only | `Get-LocalUser` |
| `Invoke-Command` | run on remote host(s) | `-ComputerName`, `-ScriptBlock` | `Invoke-Command host { Get-Process }` |
| `Get-/Set-ExecutionPolicy` | script-run policy | *not* a security boundary | `Get-ExecutionPolicy` |

When you do not know a cmdlet, `Get-Help <name> -Examples` and `<object> | Get-Member` are faster than
guessing. `Get-Verb` shows the approved verbs so you can predict names.

---

## Common pitfalls

- **Treating CSV/text fields as numbers.** `Import-Csv` and `Get-Content` give you **strings**. Sorting
  or summing without `[int]`/`[datetime]` casts sorts alphabetically — "820" lands after "2048". Use a
  calculated property or a script-block sort key.
- **`+` on strings concatenates.** `'2048' + 10` is `'204810'`, not `2058`. Cast first.
- **Forgetting `$_`.** Inside `Where-Object`/`ForEach-Object`, the current object is `$_` (or `$PSItem`).
  `Where-Object { Company -eq 'Unknown' }` silently matches nothing; you meant `$_.Company`.
- **`-eq` is not `=`.** Comparisons use `-eq -ne -gt -lt -like -match`; `=` only assigns. And `-eq` on a
  collection *filters* it rather than returning `$true`/`$false`.
- **Formatting too early.** `Format-Table`/`Format-List` produce display text, not objects — anything
  after them in the pipe can no longer see the properties. Keep `Format-*` last.
- **Thinking ExecutionPolicy stops attackers.** It stops accidental double-clicks; it is trivially
  bypassed and is not a security control.
- **Assuming all cmdlets exist everywhere.** `Get-WinEvent`, `Get-LocalUser`, and the registry drives
  are Windows-only; `pwsh` on Linux has the language and the pipeline but not those Windows providers
  (which is why this lab ships the Windows data as files).

---

## Detection and mitigation — reading PowerShell like a defender

This is a foundational, dual-use module, so the defensive angle is learning to *read* PowerShell
telemetry and to reason about the controls around it:

- **Turn on and read Script Block Logging (Event ID 4104).** It records the de-obfuscated code the
  engine runs, defeating most base64/`-EncodedCommand` tricks. In a SOC this is the first place to look
  when a host "ran PowerShell". The lab's `winevents.csv` includes a 4104 record to practise on.
- **Enable Module Logging (4103) and Transcription.** Module logging captures pipeline detail;
  transcription writes a protected text record of interactive sessions. Together they answer "what
  exactly was typed and returned?"
- **Alert on the suspicious shapes, not the tool.** `-EncodedCommand`, `-ExecutionPolicy Bypass`,
  `-WindowStyle Hidden`, `IEX`/`Invoke-Expression`, `DownloadString`/`DownloadData`, and `-nop`/`-noni`
  are high-signal substrings in command lines and 4104 events.
- **Don't rely on ExecutionPolicy.** Use application allow-listing (WDAC/AppLocker) and constrained
  language mode for real restriction; keep PowerShell updated (v2 engine removed/disabled — it has no
  logging).
- **The attacker's enumeration is the defender's inventory.** `Get-Process`, `Get-Service`,
  `Get-LocalUser`, and the `Run`-key check are run by both sides; knowing them lets you baseline a host
  and spot what does not belong.

The relevant MITRE ATT&CK techniques to connect this to the wider course: *PowerShell* (T1059.001),
*Windows Management Instrumentation* (T1047), *PowerShell Remoting for lateral movement* (T1021.006),
and *Registry Run Keys* persistence (T1547.001).

---

## Key takeaways

- PowerShell commands are **`Verb-Noun` cmdlets**; aliases (`ls`, `?`, `%`) are shortcuts, but write
  scripts with full names.
- The defining feature is the **object pipeline**: pipes carry structured .NET objects with
  **properties and methods**, so you select data *by name* instead of parsing text columns.
- **Discover** with `Get-Command`, `Get-Help`, and especially `Get-Member`; you look cmdlets up, you do
  not memorise them.
- **Types matter**: `Import-Csv`/`Get-Content` return strings — cast with `[int]`/`[datetime]` before
  sorting or summing.
- `Where-Object`, `Select-Object`, `Sort-Object`, `ForEach-Object`, `Group-Object`, and
  `Measure-Object` compose into precise one-liners over any objects; small **functions** turn those
  one-liners into reusable tools.
- The security-relevant cmdlets are `Get-Process`, `Get-Service`, `Get-ChildItem` (files *and*
  registry), `Get-WinEvent`, and `Get-LocalUser`; **remoting** (`Invoke-Command`) manages fleets and
  enables lateral movement.
- **ExecutionPolicy is not a security boundary.** Real visibility comes from **Script Block Logging
  (4104)**, module logging, and transcription — the blue team's window into living-off-the-land abuse.

---

## Further reading

- Microsoft — *PowerShell documentation* (overview, cmdlets, about_ topics):
  <https://learn.microsoft.com/powershell/>
- Microsoft — *about_Pipelines* and *about_Objects*:
  <https://learn.microsoft.com/powershell/module/microsoft.powershell.core/about/about_pipelines>
- Microsoft — *about_Execution_Policies* ("not a security system that restricts user actions"):
  <https://learn.microsoft.com/powershell/module/microsoft.powershell.core/about/about_execution_policies>
- Microsoft — *about_Logging_Windows* (script block logging, module logging, transcription):
  <https://learn.microsoft.com/powershell/module/microsoft.powershell.core/about/about_logging_windows>
- Microsoft — *PowerShell Remoting* overview:
  <https://learn.microsoft.com/powershell/scripting/learn/remoting/running-remote-commands>
- PowerShell on Linux/macOS (the `pwsh` package and container):
  <https://learn.microsoft.com/powershell/scripting/install/installing-powershell>
- MITRE ATT&CK — *Command and Scripting Interpreter: PowerShell* (T1059.001):
  <https://attack.mitre.org/techniques/T1059/001/>
- MITRE ATT&CK — *Boot or Logon Autostart Execution: Registry Run Keys* (T1547.001):
  <https://attack.mitre.org/techniques/T1547/001/>
