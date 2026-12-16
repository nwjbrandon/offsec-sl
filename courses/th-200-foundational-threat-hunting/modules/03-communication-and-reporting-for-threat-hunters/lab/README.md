# Lab: Communication and Reporting for Threat Hunters

Course: TH-200, Module 03 · Level 200

This is an **applied-writing** lab. There is nothing to install and no live
target. You are handed a completed hunt's raw evidence and you produce the
deliverables a real hunt produces: a structured **hunt report**, an **ATT&CK
coverage layer**, and the **hand-offs** to IR and detection engineering. You grade
yourself against `rubric.md`; the answer key shows a model report.

## Goal

From the synthetic completed-hunt pack, produce a report that scores **"meets"**
on every required rubric row: every template field filled, every finding supported
by the evidence in `telemetry/`, correct ATT&CK IDs, calibrated confidence, correct
TLP handling, a matching coverage layer, and a routed hand-off for each finding.

## Requirements

- A Markdown editor and a JSON editor (any text editor).
- Optional: the online MITRE ATT&CK Navigator
  (<https://mitre-attack.github.io/attack-navigator/>) to load and view your layer.
  You can complete the lab without it — the layer is plain JSON.
- MITRE ATT&CK (<https://attack.mitre.org/>) to confirm technique IDs.

## Provided files

| File | What it is |
|------|-----------|
| `scenario.md` | The hunt brief: the TLP:AMBER tip, the environment, the data you have |
| `telemetry/sysmon.log` | Synthetic Sysmon (process, network, process-access, DNS) |
| `telemetry/win-security.log` | Synthetic Windows Security (4624/4688) with the data gap |
| `telemetry/zeek-dns.log` | Synthetic Zeek DNS showing the beacon vs baseline |
| `hunt-report-template.md` | The report skeleton you fill |
| `attack-navigator-layer.json` | A starter coverage layer you complete |
| `rubric.md` | The grading rubric + the ATT&CK mapping key |

All data is synthetic (RFC 5737 documentation IPs, example domains). Read
`scenario.md` first.

## The data this describes

A finance-subnet hunt (`HUNT-2026-018`) run against a TLP:AMBER ransomware-affiliate
tip. The evidence contains one clearly compromised host, one host with a weaker
related signal, one benign look-alike (a false positive to rule out), a data gap,
and baseline traffic for contrast. Your write-up has to reflect all of that
honestly — including the clean/uncertain parts.

## How to work an exercise

Read the evidence, then write into a **copy** of the template (e.g.
`my-hunt-report.md`) and a copy of the layer. Each exercise below adds a part of
the deliverable. The last exercise assembles and self-grades the whole thing. No
solutions here — see `../answers/README.md` after you attempt it.

### Exercise 1 — TLP marking (warm-up)

The tip in `scenario.md` is `TLP:AMBER`. Your manager asks for a short write-up to
share with the company's SOC and with a managed-service client, and also wants the
executive summary pasted into a public quarterly blog post.

**Success condition:** You state the correct TLP marking for (a) the full report
and (b) the blog paste, and in one sentence explain why the blog use is not allowed
as-is and what would have to happen first. (Answer references `TLP:AMBER` rules.)

### Exercise 2 — Hypothesis and scope

Write sections **2 (Hypothesis)** and **3 (Scope)** of the report from the tip and
the environment table.

**Success condition:** A single falsifiable hypothesis sourced to `CTI-2026-204`,
with hosts/subnet and the exact time window, plus an explicit out-of-scope line.
Meets rubric R3.

### Exercise 3 — Data sources and the gap

Fill section **4 (Data sources)**. Include the retention and, critically, the known
gap(s).

**Success condition:** The table names all three sources and records the
command-line-auditing gap before 2026-11-10, phrased as something that limits what
a *non-finding* can assure.

### Exercise 4 — Write the findings (evidence then inference)

From `telemetry/`, write every finding as a section-6 block. There are three real
findings and one thing that is **not** a finding. For each real finding: quote the
evidence, infer separately, assign ATT&CK ID(s), confidence, severity, and a route.

**Success conditions:**
- The compromised host (FIN-WS-04) persistence + C2 findings are present with
  correct IDs and **high** confidence, routed to IR.
- The weaker second-host signal is reported at the correct (lower) confidence.
- The LSASS process-access is reported at **moderate** confidence, not high.
- The `FIN-WS-02` regsvr32 activity is correctly **excluded** as benign, with the
  reason (meets R4, R5, R6, R10).

### Exercise 5 — ATT&CK coverage layer

Complete `attack-navigator-layer.json`: one entry per technique you hunted, scored
with the file's convention (3 found / 2 hunted-not-found / 1 data-gap). Mirror it in
report section **7**.

**Success condition:** The layer's scores match your findings, include at least one
hunted-not-found or data-gap tile, and use the IDs from the mapping key. Optionally
load it in Navigator to confirm it renders. Meets R5, R8.

### Exercise 6 — The hand-offs

Write section **8 (Recommendations)** as routed hand-offs: an IR action, at least
one detection-engineering candidate (behavior + catching field + candidate logic +
a known false-positive source), and a telemetry-gap ticket. Each addressed to a
named owner role.

**Success condition:** Every finding from Exercise 4 has a destination; the DE item
names the behavioral invariant (not the randomizable task name) and the FP source
you ruled out in Exercise 4. Meets R9.

### Exercise 7 — Executive summary

Write section **1** last, once you know the conclusions. 3-6 sentences, conclusion
first, decision ask at the end, its own TLP label, no IDs/jargon.

**Success condition:** A non-analyst could read only this and know whether the org
is compromised, the risk, and what decision is needed. Meets R2.

### Exercise 8 — Capstone: assemble and self-grade

Combine Exercises 2-7 into one finished report plus the finished layer. Grade the
whole thing against **every** row of `rubric.md`.

**Success condition (lab goal):** Every required rubric row scores **"meets"** or
better, and your coverage layer matches your findings. Then compare against the
model report in `../answers/README.md` — note any finding you over- or under-stated.

## Teardown / reset

Nothing to tear down. To reset, delete your working copies
(`my-hunt-report.md`, your edited layer) and re-copy `hunt-report-template.md` and
`attack-navigator-layer.json`. The provided files are unchanged.
