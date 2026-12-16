# Answers: Attacking WPS Networks

Course: PEN-210 (Wireless Network Attacks) · Module 09 · Level 200 (OSWP)

Full worked solutions to the lab, plus a self-check quiz. Commands assume you are
in the module's `lab/` directory with the scapy `2.6.1` venv active and
`wps-survey.pcap` generated. Output is deterministic — your BSSIDs, SSIDs and the
flag will match exactly.

Reference facts (also printed by the generator at the end):

| SSID | BSSID | Ch | WPS posture |
|------|-------|----|-------------|
| PEN210-WPS-OPEN   | `02:00:5e:09:a0:01` | 6  | WPS on, **unlocked, PIN exposed** (the risky one) |
| PEN210-WPS-LOCKED | `02:00:5e:09:a0:02` | 1  | WPS on, **locked** (AP Setup Locked) |
| PEN210-WPS-PBC    | `02:00:5e:09:a0:03` | 11 | WPS on, **push-button only** |
| PEN210-NO-WPS     | `02:00:5e:09:a0:04` | 6  | **WPS off** (no WPS IE) |

Flag: `OSWP210{wps_ext_reg_pin_11000_tries}` (in a custom vendor element on the
PIN-exposed AP only).

---

## Exercise 1 — Generate the capture and confirm it

```bash
$ python3 generate_wps_capture.py
[+] wrote 10 beacon frames to wps-survey.pcap
    ...

$ tshark -r wps-survey.pcap -T fields -e wlan.bssid -e wlan.ssid | sort -u
02:00:5e:09:a0:01   50454e3231302d5750532d4f50454e
02:00:5e:09:a0:02   50454e3231302d5750532d4c4f434b4544
02:00:5e:09:a0:03   50454e3231302d5750532d504243
02:00:5e:09:a0:04   50454e3231302d4e4f2d575053
```

Four distinct BSSIDs, all beaconing (frame type 0 / subtype 8). The SSID comes back
as hex because `-e wlan.ssid` emits raw bytes; decode it (e.g. `printf` the hex, or
read it in Wireshark): `50454e3231302d5750532d4f50454e` → `PEN210-WPS-OPEN`, and so
on. **Success:** four APs, SSIDs as expected.

Confirm they are beacons:

```bash
$ tshark -r wps-survey.pcap -Y "wlan.fc.type_subtype==0x08" -T fields -e wlan.bssid | wc -l
10
```

---

## Exercise 2 — Enumerate which APs advertise WPS

A beacon that carries a WPS IE matches the `wps.version` field (the bare `wps`
protocol filter also works on most builds):

```bash
$ tshark -r wps-survey.pcap -Y "wps.version" -T fields -e wlan.bssid | sort -u
02:00:5e:09:a0:01
02:00:5e:09:a0:02
02:00:5e:09:a0:03
```

Only **three** of the four BSSIDs appear. `02:00:5e:09:a0:04` (`PEN210-NO-WPS`) is
absent — it broadcasts **no WPS IE**. Cross-check the WPS version advertised:

```bash
$ tshark -r wps-survey.pcap -Y "wps.version" -T fields -e wlan.bssid -e wps.version | sort -u
02:00:5e:09:a0:01   0x10
02:00:5e:09:a0:02   0x10
02:00:5e:09:a0:03   0x10
```

All advertise **WPS Version 1.0** (`0x10`). Optional cross-check with `wash`:

```bash
$ wash -f wps-survey.pcap
BSSID              Ch  dBm  WPS  Lck  ...  ESSID
02:00:5e:09:a0:01   6  -42  1.0  No   ...  PEN210-WPS-OPEN
02:00:5e:09:a0:02   1  -55  1.0  Yes  ...  PEN210-WPS-LOCKED
02:00:5e:09:a0:03  11  -61  1.0  No   ...  PEN210-WPS-PBC
```

`wash` lists exactly the three WPS APs and omits the no-WPS one — same answer.
**Success:** WPS APs = the three `a0:01/02/03`; `a0:04` has no WPS IE; version 1.0.

**Why:** the WPS IE is element 221 with OUI `00:50:F2` and OUI-type `0x04`. tshark's
`wps.*` fields only populate when that exact vendor element is present, so "has any
`wps.*` field" is equivalent to "advertises WPS".

---

## Exercise 3 — Read the WPS fields and classify each WPS AP

Pull the three decisive fields for each WPS AP:

```bash
$ for b in 01 02 03; do
    echo "== 02:00:5e:09:a0:$b =="
    tshark -r wps-survey.pcap -Y "wlan.bssid==02:00:5e:09:a0:$b" \
      -T fields -e wps.wifi_protected_setup_state \
      -e wps.ap_setup_locked -e wps.config_methods | sort -u | head -1
  done
== 02:00:5e:09:a0:01 ==
0x02        0x018c
== 02:00:5e:09:a0:02 ==
0x02   0x01 0x018c
== 02:00:5e:09:a0:03 ==
0x02        0x0080
```

Decoding **Config Methods**:

- `0x018c` = `0x0004 | 0x0008 | 0x0080 | 0x0100` = Label + Display + Push-Button +
  **Keypad** → a **PIN** (external-registrar) method is offered.
- `0x0080` = Push-Button only → **no PIN** method offered.

Classification table:

| BSSID | WPS State | AP Setup Locked | Config Methods | Posture |
|-------|-----------|-----------------|----------------|---------|
| `a0:01` | Configured (`0x02`) | *absent* (unlocked) | `0x018c` (incl. Keypad) | **WPS on, unlocked, PIN exposed** |
| `a0:02` | Configured (`0x02`) | `0x01` (**locked**) | `0x018c` (incl. Keypad) | **WPS on, locked** |
| `a0:03` | Configured (`0x02`) | *absent* | `0x0080` (push-button) | **WPS on, push-button only** |

**Why "AP Setup Locked" is absent, not `0x00`, on the unlocked APs:** many
implementations simply omit the attribute when not locked. "No `ap_setup_locked`
value" = not locked. Only `a0:02` emits `0x01`.

**Success:** one PIN-exposed/unlocked AP (`a0:01`), one locked (`a0:02`), one
PBC-only (`a0:03`), with the Config Methods values above.

---

## Exercise 4 — Extract the planted marker from the PIN-exposed AP

The marker is in a **second** vendor-specific element (a custom OUI, not the WPS
`00:50:F2`) carried **only** by the PIN-exposed AP `a0:01`. Isolate that AP's
beacons and read the bytes. The simplest reliable extraction is `strings` on an
isolated capture:

```bash
$ tshark -r wps-survey.pcap -Y "wlan.bssid==02:00:5e:09:a0:01" -w open-only.pcap
$ strings open-only.pcap | grep -o 'OSWP210{[^}]*}' | sort -u
OSWP210{wps_ext_reg_pin_11000_tries}
```

Or straight from the whole capture (the marker only appears in `a0:01`'s three
beacons anyway):

```bash
$ strings wps-survey.pcap | grep -o 'OSWP210{[^}]*}' | sort -u
OSWP210{wps_ext_reg_pin_11000_tries}
```

You can also see the raw vendor element in Wireshark / `tshark -V` — note that the
dissector treats the first OUI+type bytes separately, so `-e wlan.tag.vendor.data`
returns the payload minus its leading byte; `strings` or a hexdump gives the whole
marker cleanly:

```bash
$ tshark -r wps-survey.pcap -Y "wlan.bssid==02:00:5e:09:a0:01" -T fields -e wlan.tag.oui | sort -u
# shows both the WPS OUI (0x0050f2) and the custom OUI used for the marker element
```

**Success:** flag `OSWP210{wps_ext_reg_pin_11000_tries}`, from BSSID
`02:00:5e:09:a0:01` — the same AP classified "PIN exposed, unlocked" in Exercise 3.
That agreement is the cross-check: the marker sits on the one AP that actually
matters.

---

## Exercise 5 — Compute the WPS PIN keyspace by hand, then verify

By hand:

1. A naive 8-digit decimal PIN has **10^8 = 100,000,000** values.
2. The **8th digit is a checksum** of the first seven (no independent entropy):
   **10^7 = 10,000,000** real PINs.
3. The AP validates the PIN in **two halves** and signals (via M4/M6 vs a NACK)
   whether the **first half** is correct before the second is checked, so the halves
   are guessed **independently and added**:
   - first half = 4 digits → **10^4 = 10,000** (worst case),
   - second half = 3 digits + the checksum digit → **10^3 = 1,000** (worst case),
   - total = **10,000 + 1,000 = 11,000**.

Verify:

```bash
$ python3 wps_keyspace.py
...
  first half  (4 digits)           : 10^4 =       10,000
  second half (3 digits + checksum): 10^3 =        1,000
  worst-case total                 :              11,000
Reduction vs naive 10^8            : 9,091x smaller
ANSWER - worst-case PIN attempts   : 11000
```

**Why it matters even with a strong PSK:** the external-registrar PIN method, on
success, makes the AP **return the WPA2 passphrase** to the registrar. So ~11,000
online guesses recover the PSK **regardless of how long or random that PSK is** —
WPS, not the passphrase, is the weak link. **Success:** 11,000, derivation explained.

---

## Exercise 6 — Defensive remediation: which APs need WPS disabled?

| BSSID / SSID | Action | Reason (from the capture) |
|--------------|--------|---------------------------|
| `a0:01` PEN210-WPS-OPEN | **Disable WPS now (top priority)** | WPS on, **unlocked**, Config Methods include the **Keypad/PIN** bit → external-registrar PIN is exposed; ~11,000 online guesses (or a single-exchange Pixie-Dust) would leak the PSK. |
| `a0:02` PEN210-WPS-LOCKED | **Disable WPS** | "Locked" only slows online guessing; lockouts are often temporary / reset on reboot, and **Pixie-Dust needs no online guessing**. Locked ≠ safe. |
| `a0:03` PEN210-WPS-PBC | **Low risk; disable for defence-in-depth** | Config Methods = `0x0080` (push-button only), **no PIN** method → no remotely guessable secret. Acceptable if WPS is genuinely needed; otherwise disable too. |
| `a0:04` PEN210-NO-WPS | **No action** | No WPS IE present → nothing to attack. This is the desired end-state for the others. |

**Verification from a follow-up survey** (checkable, not just "I clicked disable"):
after disabling WPS, re-capture beacons and confirm the **WPS IE is absent** — i.e.
the AP no longer matches `tshark -Y "wps.version"` and no longer appears in
`wash -f`. For the PBC-restricted AP, confirm **Config Methods = `0x0080`** only,
with no Label/Display/Keypad bits.

**Success:** `a0:01` flagged as top priority; `a0:02` still needs disabling with the
"locked ≠ safe" justification; `a0:03` low risk; `a0:04` no action; verification is
capture-based.

---

## Exercise 7 — (optional, hardware-gated)

No written solution: outcomes depend on your own AP. Expected behaviour — your AP
appears in `sudo wash -i <mon>` with a WPS IE when WPS is enabled and **disappears**
(no WPS IE) when you disable WPS, mirroring Exercises 2-4. Remember: **observation
only** — no `reaver`/`bully` PIN attempts against any network, and restore the
adapter to managed mode (`sudo airmon-ng stop <mon>`) afterwards.

---

## Self-check quiz

1. **WPS sits on top of WPA2 — why does a weakness in WPS matter even if the WPA2
   passphrase is 30 random characters?**
   Because the external-registrar PIN method, on success, makes the AP hand the
   **WPA2 passphrase (PSK) itself** to the registrar. WPS bypasses the passphrase
   entirely, so its strength is irrelevant once WPS-PIN is exploitable.

2. **An 8-digit PIN has 10^8 values. Give the two reductions and the final
   worst-case number of online guesses.**
   (a) The 8th digit is a checksum → 10^7. (b) The PIN is validated in two
   independently confirmable halves (4 digits + 3 digits + checksum), guessed
   additively → 10,000 + 1,000 = **11,000**.

3. **In the Registration Protocol, what tells the attacker that the first half of
   the PIN was correct, enabling the halves to be attacked separately?**
   The AP's response to M3: it sends **M4** (proceeding) if the first half is
   correct, or a **NACK** if it is wrong — before the second half is ever checked.

4. **What is the root cause of the Pixie-Dust weakness, and why is it worse than
   the online PIN brute force?**
   A **random-number-generation / entropy failure** in some vendor chipsets: the
   secret nonces `E-S1`/`E-S2` are predictable (weak PRNG or set to 0). It is worse
   because the PIN can be recovered **offline from a single captured exchange**,
   bypassing AP lockout/rate-limiting entirely.

5. **Which element ID / OUI / OUI-type identifies a WPS information element in a
   beacon?**
   Element ID **221** (vendor-specific), OUI **`00:50:F2`**, OUI-type **`0x04`**.

6. **An AP's WPS Config Methods field reads `0x0080`. Is the external-registrar PIN
   method exposed? What about `0x018c`?**
   `0x0080` = Push-Button only → **no PIN** method exposed (low risk). `0x018c`
   includes the **Keypad** bit (`0x0100`) plus Label/Display → **PIN exposed**.

7. **You see `AP Setup Locked = 0x01` on a WPS AP. Is the AP safe from WPS attack?
   Why or why not?**
   No. Lockout only slows the **online** PIN brute force; lockouts are frequently
   temporary or reset on reboot, and **Pixie-Dust needs no online guessing**, so a
   locked AP can still be vulnerable. Disable WPS.

8. **Why is PBC (push-button) considered far lower risk than the external-registrar
   PIN?**
   PBC has **no remotely guessable secret**: it requires a physical/virtual button
   press within a short (~120 s) window. The only concern is a "push-button race"
   requiring attacker proximity during that window.

9. **Name one network-side signal a WIDS could use to detect an online WPS PIN
   brute force, and one reason monitoring alone is insufficient.**
   Signal: a single client MAC driving a stream of **WPS EAP (EAP-WSC) registration
   attempts with repeated M4/M6 NACKs** / registrar associations against one BSSID.
   Insufficient because **Pixie-Dust is largely offline** (one capture, then leave),
   producing little ongoing telemetry.

10. **After disabling WPS on an AP, how do you verify the fix from a capture?**
    Re-survey its beacons and confirm the **WPS IE (221 / `00:50:F2` / type `0x04`)
    is absent** — the AP no longer matches `tshark -Y "wps.version"` and no longer
    appears in `wash -f`.
