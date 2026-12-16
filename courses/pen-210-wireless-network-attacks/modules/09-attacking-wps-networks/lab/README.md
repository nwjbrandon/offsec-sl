# Lab: Attacking WPS Networks

Course: PEN-210 (Wireless Network Attacks) · Module 09 · Level 200 (OSWP)

## Goal

Learn to **recognise Wi-Fi Protected Setup (WPS) from the air, judge which APs are
exposed, prove why the WPS PIN is weak, and decide where to disable it** — all
offline, against beacons you generated for networks **you own**. This lab is
deliberately **enumeration- and defence-focused**: there is no PIN-brute-force
walkthrough. The core OSWP skill assessed here is being able to *explain* and
*detect* the WPS weakness and remediate it, not to run `reaver` against a network.

The whole core lab is **offline and reproducible**: a pinned-scapy generator writes
a small capture of four beaconing APs with different WPS postures. No radio, no
monitor mode, no third-party traffic. One optional exercise touches a live radio
and is **hardware-gated to your own isolated AP**.

Everything is fabricated locally: documentation-style BSSIDs (`02:00:5e:09:a0:0x`)
and lab SSIDs (`PEN210-WPS-*`).

## Requirements

- Linux (Kali ideal) or macOS.
- **Python 3.9+** and **scapy `2.6.1`** (for the generator only):
  ```bash
  python3 -m venv venv && . venv/bin/activate && pip install scapy==2.6.1
  ```
- **tshark / Wireshark `4.2.x`** to read the WPS information element.
- Optional: **reaver `1.6.6`** package, which provides **`wash`**, to list WPS APs
  from the pcap (`wash -f`). If unpackaged, tshark covers every exercise.
- Optional (Exercise 5 only, hardware + isolated lab): a monitor-mode adapter and
  an AP you own that supports WPS.

Verify your toolchain:

```bash
python3 --version                 # 3.9+
python3 -c "import scapy; print(scapy.__version__)"   # 2.6.1
tshark --version | head -1        # 4.2.x
wash --help 2>&1 | head -1        # reaver 1.6.6 (optional)
```

## Setup

From this `lab/` directory, generate the offline capture:

```bash
python3 generate_wps_capture.py
```

You should see one file written:

- `wps-survey.pcap` — 10 beacon frames from four APs you own, each with a different
  WPS posture.

The generator is short and readable, but **do not read it until you finish the
exercises** — it prints which AP is which (and names the flag's location) at the
end. The output is deterministic: re-running gives an identical capture.

## Scenario / topology

A passive survey of four access points **you own**, captured on your bench. You
have not been told each AP's WPS posture — reading it out of the beacons is the
exercise.

```
   wps-survey.pcap  (passive beacon survey, no association, no transmission)

     PEN210-WPS-OPEN     02:00:5e:09:a0:01  ch6   ??? 
     PEN210-WPS-LOCKED   02:00:5e:09:a0:02  ch1   ???
     PEN210-WPS-PBC      02:00:5e:09:a0:03  ch11  ???
     PEN210-NO-WPS       02:00:5e:09:a0:04  ch6   ???

   One of these APs carries a planted marker (flag) in a custom vendor-specific
   element - reading it proves you isolated the single PIN-exposed AP.
```

The flag format is `OSWP210{...}`.

## Exercises

Work in order; each builds on the last. Record your answers — the self-check quiz
in `answers/` refers back to them. Do **not** read `answers/` until you are done.

### Exercise 1 — Generate the capture and confirm it

Run the generator and confirm the capture exists and contains beacon frames from
four distinct BSSIDs.

**Success condition:** `wps-survey.pcap` exists, and you can list **exactly four
distinct BSSIDs**, each beaconing, with their SSIDs `PEN210-WPS-OPEN`,
`PEN210-WPS-LOCKED`, `PEN210-WPS-PBC`, `PEN210-NO-WPS`.

### Exercise 2 — Enumerate which APs advertise WPS

Using only `tshark` and `wps-survey.pcap` (optionally cross-checking with
`wash -f wps-survey.pcap`), determine which of the four APs advertise a WPS
information element and which do not.

**Success condition:** you correctly list **which APs carry a WPS IE** (element
221, OUI `00:50:F2`, OUI-type `0x04`) and which **do not**, and you can state the
**WPS Version** advertised. You should find that exactly **one** of the four APs
has **no** WPS IE at all.

### Exercise 3 — Read the WPS fields and classify each WPS AP

For each WPS-advertising AP, read three fields from the WPS IE: **Wi-Fi Protected
Setup State**, **AP Setup Locked**, and **Config Methods**. Decide, for each,
whether the **external-registrar PIN method is exposed**, whether it is **locked**,
or whether the AP is **push-button only**.

**Success condition:** you produce a table mapping each WPS AP to a posture:
- one AP: **WPS on, unlocked, PIN exposed** (Config Methods include a keypad/PIN
  bit; no AP Setup Locked),
- one AP: **WPS on but locked** (AP Setup Locked = `0x01`),
- one AP: **WPS on, push-button only** (Config Methods = `0x0080`, no PIN bits).

State the Config Methods hex value for each and name which bits are set.

### Exercise 4 — Extract the planted marker from the PIN-exposed AP

Exactly one AP — the single **PIN-exposed, unlocked** one — carries a marker in a
**custom** vendor-specific element (a different OUI from the WPS element). Isolate
that AP's beacons and extract the marker.

**Success condition:** you recover the flag `OSWP210{...}` and can state the
**BSSID** it came from. Confirm that BSSID is the same AP you classified as
"PIN exposed, unlocked" in Exercise 3 (this is the cross-check that you isolated
the right AP).

### Exercise 5 — Compute the WPS PIN keyspace by hand, then verify

Without running any attack, work out on paper how many online guesses the
external-registrar PIN method requires in the **worst case**, starting from a naive
8-digit PIN. Account for (a) the checksum digit and (b) the two-independent-halves
validation. Then run the provided `wps_keyspace.py` to check your arithmetic.

**Success condition:** you arrive at the reduced number **11,000** (= 10,000 +
1,000), can explain each reduction step (`10^8 → 10^7 → 11,000`), and `wps_keyspace.py`
prints the same final number. State in one sentence why this matters even when the
WPA2 passphrase is strong.

### Exercise 6 — Defensive remediation: which APs need WPS disabled?

Combining Exercises 2-4, produce a short remediation list: for **each** of your
four APs, state whether you would **leave WPS as-is, restrict it to PBC, or disable
WPS entirely**, and give the one-line reason drawn from the capture. Then state how
you would **verify** the fix from a follow-up survey.

**Success condition:** your list correctly singles out the **PIN-exposed, unlocked
AP** as the top priority to disable WPS on; treats the **locked** AP as still
needing WPS disabled (explain why "locked" is not "safe"); accepts the **PBC-only**
AP as low risk (or recommends disabling for defence-in-depth); and confirms the
**no-WPS** AP needs no action. Your verification step must be checkable from a
capture — e.g. "re-survey and confirm the WPS IE (221/00:50:F2/04) is **absent**
from the AP's beacons / `wash -f` lists it no longer."

### Exercise 7 — (OPTIONAL, hardware + isolated-lab only) observe real WPS beacons

> **Legal + hardware gate.** Only with an AP and adapter **you own**, in an
> RF-isolated space, surveying **your own** network. Do **not** run any PIN brute
> force (`reaver`/`bully`) against any network — this exercise is **observation
> only**. Scanning or attacking networks you do not own is illegal.

Put your own adapter in monitor mode and run `sudo wash -i <mon>` (or capture
beacons with `airodump-ng` and read them in Wireshark) to observe the **real** WPS
IE your own AP broadcasts. Toggle WPS on/off (and PIN vs PBC, if supported) in your
AP's admin page and re-survey.

**Success condition:** you observe your own AP appear in `wash` when WPS is enabled
and **disappear** (no WPS IE) when WPS is disabled, matching the offline behaviour
you saw in Exercises 2-4. Restore the adapter to managed mode afterwards.

## Teardown / reset

```bash
# remove generated artifacts
rm -f wps-survey.pcap
# if you did Exercise 7, restore your adapter and re-enable your normal AP config
sudo airmon-ng stop wlan0mon 2>/dev/null
deactivate 2>/dev/null   # leave the scapy venv
```

To start over, re-run `python3 generate_wps_capture.py` — the output is
deterministic, so you get an identical capture every time.
