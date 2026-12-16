# Lab: Manual Network Connections

Course: PEN-210 (Wireless Network Attacks) · Module 16 · Level 200 (OSWP)

## Goal

Learn the `wpa_supplicant` manual-connection workflow by **building and linting the config files** and
**diagnosing connection state from saved tool output** — then, optionally and only on a network you
own, perform the real association. The core lab (Exercises 1-6) is **100% offline**: it needs only
Python 3, no radio, no root, no monitor mode, and transmits nothing. Everything is deterministic, so
your results match the worked answers exactly.

You will produce correct `wpa_supplicant.conf` files for open / WPA2-PSK / WPA2-Enterprise / hidden
networks, derive a PSK the way `wpa_passphrase` does, read the connection state out of `wpa_cli`,
`iw`, and `journalctl` fixtures, diagnose a wrong-key failure, and recover the lab flag.

## What you are given

In this `lab/` directory:

- `build_wpa_conf.py` — pure-Python helper: `psk`, `build`, `validate`, `flag` subcommands.
- `samples/` — pinned reference configs: `open.conf`, `wpa2-psk.conf`, `hidden.conf`,
  `wpa2-enterprise.conf`, and `broken.conf` (three deliberate mistakes for Exercise 5).
- `fixtures/` — saved real-shaped tool output for the offline diagnosis exercises:
  `wpa_cli_status_associating.txt`, `wpa_cli_status_4way.txt`, `wpa_cli_status_completed.txt`,
  `wpa_cli_status_disconnected.txt`, `iw_dev.txt`, `iw_link_connected.txt`, `iw_event_success.txt`,
  `iw_event_wrongkey.txt`, `journalctl_success.txt`, `journalctl_wrongkey.txt`, `dhclient.txt`.

Lab network facts (fabricated, local — nothing is on air):

- WPA2-PSK network: SSID `PEN210-LAB`, passphrase `WirelessLab2026!`, channel 6 (2437 MHz),
  BSSID `24:a4:3c:10:20:30`.
- Hidden network: SSID `PEN210-HIDDEN`, passphrase `HiddenNode_77`.
- Enterprise network: SSID `PEN210-CORP`, PEAP/MSCHAPv2, identity `labuser`.
- Open network: SSID `PEN210-OPEN`.
- Lab station MAC: `02:00:5e:c1:1e:07`.

The flag has the form `OSWP210{...}` and is **derived from the WPA2-PSK key**, so you can only produce
it by deriving the PSK correctly — it cannot be `grep`-ed from any file.

## Requirements

- **Python 3.8+** (standard library only — nothing to install).
- A text editor and a shell. `xxd`/`grep`/`sort` are handy but not required.
- Optional (Exercise 7 only, hardware-dependent): a managed-mode Wi-Fi adapter, `wpa_supplicant 2.10+`,
  `iw 5.19+`, `iproute2`, `rfkill`, `dhclient`/`dhcpcd`, and **an access point you own**.

Verify your toolchain:

```bash
python3 --version                          # 3.8 or newer
python3 build_wpa_conf.py flag             # should print the lab ssid/psk/flag
```

## Setup

Nothing to generate — the helper and fixtures are ready. From this `lab/` directory:

```bash
python3 build_wpa_conf.py --help           # see the subcommands
ls samples fixtures                        # the configs and the saved tool output
```

Try the exercises before reading `build_wpa_conf.py` in full — it narrates several of the answers.

## Scenario / topology

```
   station 02:00:5e:c1:1e:07  (your managed-mode client)
        |
        |  wpa_supplicant.conf  (one network={} block per target)
        v
   [ PEN210-LAB ]  BSSID 24:a4:3c:10:20:30  ch 6  WPA2-PSK/CCMP  gw 192.168.50.1
   [ PEN210-HIDDEN ]  non-broadcast SSID, WPA2-PSK  (needs scan_ssid=1)
   [ PEN210-CORP ]  WPA2-Enterprise PEAP/MSCHAPv2   (needs ca_cert)
   [ PEN210-OPEN ]  open, key_mgmt=NONE

   pipeline:  ip link up -> scan -> auth -> assoc -> 4-way handshake
              -> wpa_state=COMPLETED (L2) -> dhclient (L3) -> verify
```

## Exercises

Work in order; each builds on the last. Record your answers — the quiz in `answers/` refers back to
them. Do **not** read `answers/` until you are done.

### Exercise 1 — Derive the PSK

Using **only** `build_wpa_conf.py psk` (or, if you prefer, real `wpa_passphrase`), derive the 256-bit
PSK for the lab WPA2-PSK network (SSID `PEN210-LAB`, passphrase `WirelessLab2026!`). Then derive it
again for the **hidden** network (SSID `PEN210-HIDDEN`, passphrase `HiddenNode_77`).

**Success condition:** you report both 64-hex PSKs, and you can state *why* they differ even though you
used the same tool — i.e. name the input that salts the derivation.

### Exercise 2 — Build a config for every network type

Produce a complete `wpa_supplicant.conf` network block for each of the four shapes: **open**
(`PEN210-OPEN`), **WPA2-PSK** (`PEN210-LAB`), **hidden** (`PEN210-HIDDEN`), and **WPA2-Enterprise**
(`PEN210-CORP`, PEAP/MSCHAPv2, identity `labuser`, password `R@dius_pw1`, CA
`/etc/ssl/certs/lab-ca.pem`).

**Success condition:** for each block you can point to the **one or two lines** that make it that type
and no other — the open block has `key_mgmt=NONE` and no `psk`; the hidden block differs from the plain
PSK block by exactly one line; the enterprise block carries the server-validation line. State each
distinguishing line.

### Exercise 3 — Lint the configs

Run the validator against every file in `samples/`.

**Success condition:** you can say which files pass (`[OK]`) and which fails (`[FAIL]`), and for the
hidden config you can explain the `[note]` the validator prints. State the exit code the validator
returns for a clean file versus a broken one.

### Exercise 4 — Read the connection state from fixtures

For each of these fixtures, state the `wpa_state` and what it means about where in the pipeline the
client is, and whether the client has an IP address yet:
`fixtures/wpa_cli_status_associating.txt`, `fixtures/wpa_cli_status_4way.txt`,
`fixtures/wpa_cli_status_completed.txt`, `fixtures/wpa_cli_status_disconnected.txt`.

**Success condition:** you correctly order the three active states along the pipeline
(ASSOCIATING → 4WAY_HANDSHAKE → COMPLETED), and for the COMPLETED fixture you **extract the assigned IP
address** and explain which step put it there (and why the earlier states have none).

### Exercise 5 — Find and explain the three mistakes in `broken.conf`

Run the validator on `samples/broken.conf`, then open the file. There are **three** deliberate defects.

**Success condition:** you name all three (a too-short PSK passphrase, an open network carrying a
`psk`, and an enterprise block with no server-certificate validation), and for each you explain in one
sentence *what actually goes wrong on real hardware* — not just what the linter prints.

### Exercise 6 — Diagnose the wrong-key failure, and recover the flag

Compare `fixtures/journalctl_success.txt` + `fixtures/iw_event_success.txt` against
`fixtures/journalctl_wrongkey.txt` + `fixtures/iw_event_wrongkey.txt`. Identify, with specific log
lines, how a **wrong PSK** fails and at which stage — and explain why authentication and association
still *succeed* in that case. Then recover the lab flag.

**Success condition:** you cite the exact lines that distinguish success from the wrong-key failure
(the `4-Way Handshake failed` / `WRONG_KEY` message and the `iw event` `reason: 15`), state the stage
at which a wrong key dies, and paste the flag `OSWP210{...}` produced by `build_wpa_conf.py flag` —
explaining in one line how that value is derived from the PSK.

### Exercise 7 — (OPTIONAL, hardware-dependent) Connect to your OWN network

> **Legal + hardware gate. Run this only against a wireless network you own and control.** This is the
> ordinary act of joining your own AP from the CLI — it attacks nothing. Do **not** point it at any
> network you are not authorised to use. If you have no spare adapter/AP, skip it: Exercises 1-6 cover
> the config-building and diagnosis that the module is really about, and the fixtures are the exact
> offline substitute for the tool output you would see.

On a managed-mode adapter, write a `wpa_supplicant.conf` for **your own** AP (use
`build_wpa_conf.py build --type psk ...` with your own SSID/passphrase), stop NetworkManager for the
interface, bring the link up, start `wpa_supplicant`, obtain a lease, and verify.

**Success condition:** `wpa_cli -i <iface> status` shows `wpa_state=COMPLETED` for your own SSID,
`ip addr` shows a lease, and you can `ping` your own gateway. Note the `wpa_state` transitions you
observed and compare them to the fixtures from Exercises 4/6. Restore NetworkManager afterwards.

## Teardown / reset

The offline lab writes nothing outside this directory and needs no reset — re-run any command for an
identical result. If you built scratch configs, remove them:

```bash
rm -f /tmp/wpa-*.conf my-*.conf            # any scratch configs you generated
```

If you did Exercise 7 on your own hardware, restore your normal networking:

```bash
sudo pkill wpa_supplicant                  # stop the supplicant you started
sudo systemctl start NetworkManager        # hand the interface back to the manager
```
