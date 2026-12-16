# Lab: Threat Hunting with IoCs — TH-200 Capstone Hunt

Course: TH-200, Module 06 (final module)

## Goal

You are a threat hunter at **Example Corp**. A partner SOC has sent a TLP:AMBER
brief on the **WULFPACK** intrusion set (`intel/threat-report.md`) and a list of
indicators (`intel/iocs.csv`). Your job, end to end:

1. **Sweep** Example Corp's endpoint **and** network telemetry for the IoCs.
2. **Confirm** the true hits and **reject** any false positive through enrichment.
3. **Pivot** from a confirmed IoC to the surrounding TTP-level activity.
4. **Reconstruct** the full intrusion as a kill chain mapped to MITRE ATT&CK.
5. **Report** your findings, tying network and endpoint evidence together and
   recommending which detections to operationalise and which IoCs to retire.

This capstone deliberately reuses Module 04's victim network
(`FIN-WS-07` = `10.10.20.52`, `FS-01` = `10.10.30.20`, `DC01` = `10.10.10.10`)
and adds the endpoint side, so it ties the whole course together.

> **Everything here is synthetic.** All hosts, addresses (RFC 1918 / RFC 5737),
> domains (`*.example`, reserved by RFC 6761) and hashes are fabricated. File
> hashes carry a deliberate `0ff5ec` marker so they can never be mistaken for
> real indicators. No malware, binary or real capture ships with this lab.

## Requirements

- Python **3.11+** (standard library only — no third-party packages).
- Optional, to exercise the detection formats: `sigma-cli==1.0.5` (pip) and
  `yara 4.5.x` (system package). Neither is required to complete the hunt.
- No network access, no VM, no containers. Everything runs offline on local
  files.

## Setup

```bash
cd lab/scripts
python3 -I gen_telemetry.py            # (re)generate telemetry/ — deterministic
```

The dataset is small and byte-for-byte reproducible; a copy is already checked
in under `telemetry/`, so you can start hunting immediately. Regenerate only if
you want to confirm the pipeline or after editing the generator.

## Data sources (what you are hunting in)

```
lab/
├── intel/
│   ├── threat-report.md     # the WULFPACK brief (TLP:AMBER, synthetic)
│   └── iocs.csv             # the IoC list: type,value,pyramid_level,source,first_seen,note
├── telemetry/               # the environment's logs (JSON lines)
│   ├── edr_process.json     # process_creation (host,user,pid,ppid,image,parent_image,command_line,sha256)
│   ├── edr_file.json        # file_create (target_filename, sha256)
│   ├── edr_registry.json    # registry_set (target_object, details)
│   ├── edr_netconn.json     # endpoint-observed connections (pid,image,remote_ip,remote_port,bytes_sent)
│   ├── net_conn.json        # network-sensor flows (orig/resp, bytes, duration)  [Zeek-style]
│   ├── net_dns.json         # DNS queries/answers
│   └── net_ssl.json         # TLS: SNI, version, ja3, validation_status
├── rules/
│   ├── wulfpack_persistence.sigma.yml   # SAMPLE Sigma (behavioural, TTP-level)
│   └── wulfpack_implant.yar            # SAMPLE YARA (content, teaching form only)
└── scripts/
    ├── gen_telemetry.py     # deterministic dataset generator
    └── ioc_sweep.py         # stdlib IoC sweeper (read-only)
```

## Network diagram

```
             Internet (RFC 5737 documentation space)
  192.0.2.77 (C2)   198.51.100.50 (exfil)   203.0.113.200 (stager)
  203.0.113.15 (EDR cloud, BENIGN)   203.0.113.60 (approved backup, BENIGN)
        |                 |                   |
   ─────┼─────────────────┼───────────────────┼────────  egress / NSM sensor
        |
   10.10.0.0/16  Example Corp
    ├─ 10.10.20.0/24  workstations   FIN-WS-07 = 10.10.20.52  (patient zero)
    ├─ 10.10.30.0/24  servers        FS-01     = 10.10.30.20  (pivot/exfil)
    └─ 10.10.10.0/24  core           DC01      = 10.10.10.10   resolver 10.10.10.5
```

## Exercises

Work in order; each builds on the last. Record every answer — you will fold them
into the final report (Exercise 7).

### Exercise 1 — Baseline the IoC list (warm-up)

Open `intel/iocs.csv`. Without running anything yet:

- Count the indicators of each **type** and note the **Pyramid of Pain** level
  of each.
- Identify the three entries the brief flags as suspect (one likely false
  positive, one rotated/decayed, one unrelated).

**Success:** you can state, for every indicator, its type, pyramid level, and
whether you expect it to (a) hit and be real, (b) hit but be benign, or (c) not
hit — *before* you sweep.

### Exercise 2 — Sweep the environment

Run the sweeper across all telemetry:

```bash
cd scripts
python3 -I ioc_sweep.py --iocs ../intel/iocs.csv --telemetry ../telemetry
```

**Success:** you can report the exact count of indicators that produced **hits**
versus **no hits**, and name every file in which `192.0.2.77` appears.

### Exercise 3 — Confirm hits and reject the false positive

For each hit, use `--verbose` (or grep the telemetry) to pull the matching
records and answer: which **host**, which **user/process**, which **direction**,
and is the destination **known-good**?

```bash
python3 -I ioc_sweep.py --verbose | less
```

One hit is a **false positive** planted on purpose. Identify it and justify the
rejection with at least two enrichment facts (how many hosts, cert validity,
interval, destination role).

**Success:** a short table of every hit with a verdict (true positive / false
positive) and the evidence for each. Exactly one indicator is rejected.

### Exercise 4 — Pivot from an IoC to the process and parent tree

Take the confirmed C2 IP. Find it in `edr_netconn.json` to get the **process and
host** behind the beacon, then walk the `ppid` chain in `edr_process.json` back
to its origin.

```bash
# e.g. find the process behind the C2 beacon, then its ancestry
grep 192.0.2.77 ../telemetry/edr_netconn.json
grep -i svchost32 ../telemetry/edr_process.json
```

**Success:** you can draw the full process tree from the first user action down
to the implant, naming every process and its ATT&CK technique.

### Exercise 5 — Pivot from atomic IoC up to a TTP

Pick the persistence IoC (the Run-value name). Instead of hunting that exact
value, express the **behaviour** behind it: "a process running from a
world-writable directory writes an autostart key." Review
`rules/wulfpack_persistence.sigma.yml` and explain, in one or two sentences,
why that rule would still fire if the adversary changed the implant's hash,
IP, file name **and** the Run-value name — but recompiled from the same playbook.

**Success:** you can name two detections from this intrusion that survive IoC
decay, and state the one condition under which each would *stop* working.

### Exercise 6 — Follow the pivot to the second host and the impact

From `FIN-WS-07`, find the **new east-west connections** (SMB/WinRM) to servers,
follow them to `FS-01`, and reconstruct what happened there: remote execution,
collection, exfiltration volume and destination, and the impact actions.

```bash
grep -E '"10.10.30.20"|"10.10.10.10"' ../telemetry/net_conn.json
grep FS ../telemetry/edr_process.json   # events on FS-01
```

**Success:** you can state the exfil **destination, volume and direction**, and
name the two **impact** actions on `FS-01` with their ATT&CK IDs.

### Exercise 7 — Capstone: full kill chain, ATT&CK map, and hunt report

Tie Exercises 1–6 into one report (use the Module 03 reporting structure):

- Executive summary (3–5 sentences, non-technical).
- Scope, data sources and the tasking/hypothesis.
- **Findings as a kill chain**, every step mapped to an ATT&CK technique ID,
  with network **and** endpoint evidence for each.
- The **confirmed IoCs** and the **rejected false positive** (with reasoning).
- Impact assessment: what was staged, exfiltrated, and whether recovery was
  inhibited.
- Recommendations: which atomic IoCs to deploy as expiring tripwires, which
  **TTP-based detections** to operationalise, and the mitigations for what was
  abused.
- Mark it **TLP:AMBER**.

**Success criteria (capstone):**
1. All real IoC hits found and the false positive rejected with evidence.
2. At least one documented pivot from an atomic IoC to a TTP.
3. A full kill chain from initial access to impact, reconstructed from **both**
   network and endpoint telemetry, every stage mapped to ATT&CK.
4. A written hunt report containing the above.

## Teardown / reset

Nothing persistent is created. To reset the dataset to its canonical state:

```bash
cd scripts
rm -f ../telemetry/*.json
python3 -I gen_telemetry.py
```

(The generator is deterministic, so this reproduces the identical dataset.)
