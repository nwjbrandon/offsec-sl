# Lab: Attacking WPA Enterprise

Course: PEN-210 (Wireless Network Attacks) · Module 11 · Level 200 (OSWP)

## Goal

Understand WPA2-Enterprise (802.1X / PEAP-MSCHAPv2) end to end, then recover a user's password from a
captured MSCHAPv2 exchange **offline**. You will stand up a real RADIUS server locally to watch
enterprise auth work, prove which client configuration is exploitable (server-certificate validation
on vs off), read the outer EAP negotiation from a capture, extract the inner MSCHAPv2
challenge/response that a rogue RADIUS would log, and crack it against a tiny wordlist with `asleap`
and `hashcat`.

The whole core lab is **offline and reproducible**: a standard-library Python generator writes all the
credential material, describing a network you own. No radio, no monitor mode, no third-party traffic.
A local FreeRADIUS Docker container (the understanding part) runs only on your machine. The one live
rogue-RADIUS/evil-twin exercise is **optional, gated, and your-own-gear-in-an-isolated-lab only**.

Everything is fabricated locally: locally-administered MACs (`02:00:5e:...`), the lab SSID
`PEN210-CORP`, and an invented identity `j.reyes` whose password you will recover.

## Requirements

- Linux (Kali ideal) or macOS.
- **Python 3.9+** (standard library only — no pip installs for the generator).
- **tshark / Wireshark `4.2.x`** to read the EAP capture.
- **asleap `2.2`** and/or **hashcat `6.2.6`** for the offline crack.
- **Docker + Compose** (for the FreeRADIUS understanding exercise). Image:
  `freeradius/freeradius-server:3.2.3`.
- Optional: **eapol_test** (from wpa_supplicant `2.10`; build from source if unpackaged).
- Optional (Exercise 6 only, hardware + isolated lab): a monitor-mode adapter, `hostapd-wpe` or
  `eaphammer`, and an AP + client device **you own**.

Verify your toolchain:

```bash
python3 --version                 # 3.9+
tshark --version | head -1        # 4.2.x
asleap 2>&1 | head -1             # asleap 2.2
hashcat --version                 # 6.2.6
docker --version                  # 24.x
```

## Setup

From this `lab/` directory, generate the offline artifacts:

```bash
python3 generate_enterprise_lab.py
```

You should see three files written:

- `eap-exchange.pcap` — the outer 802.1X/EAP negotiation (10 frames).
- `hostapd-wpe.log` — a simulated rogue-RADIUS credential log (username, challenge, response).
- `wordlist.txt` — a 12-entry wordlist that contains the lab password.

The generator is standard-library only and self-validates its MSCHAPv2 crypto against the RFC 2759 test
vectors at start-up, so the capture is real, crackable crypto. It is short and readable, but **do not
read it until you finish the exercises** — it prints the answer at the end.

## Scenario / topology

A corporate WPA2-Enterprise SSID `PEN210-CORP` you own, using **PEAPv0 / EAP-MSCHAPv2**. The outer
identity is `anonymous`; the real user is `j.reyes`. An attacker has stood up a look-alike SSID with a
rogue RADIUS; a company laptop with **weak server-certificate validation** connected to it and leaked
its inner MSCHAPv2 exchange (captured in `hostapd-wpe.log`).

```
   Understanding (Ex 1-2):  supplicant(eapol_test) <--EAPOL--> AP(relay) <--RADIUS--> FreeRADIUS(Docker)

   Attack chain (Ex 3-5):   eap-exchange.pcap  -> identify PEAP + anonymous outer identity
                            hostapd-wpe.log    -> extract MSCHAPv2 challenge + NT-response
                            wordlist.txt       -> crack offline -> recover j.reyes' password (FLAG)
```

The flag is the recovered **plaintext password** of `j.reyes`.

## Exercises

Work in order; each builds on the last. Record your answers — the self-check quiz in `answers/` refers
back to them. Do **not** read `answers/` until you are done.

### Exercise 1 — Stand up enterprise auth and name the three roles

Start the local RADIUS server (`cd freeradius && docker compose up`). Using `eapol_test` with the
**secure** profile (export the server CA first, as the profile comments explain), complete a full
EAP-PEAP/MSCHAPv2 authentication against it. Read the FreeRADIUS `-X` debug output.

**Success condition:** `eapol_test` reports `SUCCESS`, and from the server debug output you can point
to (a) the **supplicant**, (b) the **authenticator/NAS**, and (c) the **authentication server** in
this exchange, say which protocol carries the supplicant↔NAS leg vs the NAS↔server leg, and name the
**outer identity** and the **EAP method** used.

> If you cannot install `eapol_test`, confirm the server is reachable another way (e.g. `radtest` for
> PAP, or the container's debug log) and proceed — Exercises 3-5 do not require it.

### Exercise 2 — Prove which client configuration is vulnerable

Run `eapol_test` twice against the same server: once with `eapol_test_secure.conf` and once with
`eapol_test_insecure.conf`. Inspect how each handles the server certificate.

**Success condition:** you can state which profile **validates the server certificate** and which
trusts any server, identify the exact option(s) that make the difference, and explain in one or two
sentences why the insecure profile is the one that lets a **rogue RADIUS** harvest the user's
credential.

### Exercise 3 — Fingerprint the EAP method from the capture

Using only `tshark` and `eap-exchange.pcap`, determine the EAP method in use and the outer identity.

**Success condition:** you correctly name the **EAP method** (and its numeric EAP type), state the
**outer identity** string, and explain why the inner MSCHAPv2 username and challenge/response are
**not** visible anywhere in this passive capture.

### Exercise 4 — Extract the MSCHAPv2 challenge/response

From `hostapd-wpe.log`, extract the material needed to crack the credential and put it into the exact
input formats that `asleap` and `hashcat -m 5500` expect.

**Success condition:** you can state the **username**, the 8-byte **challenge (ChallengeHash)**, and
the 24-byte **NT-response**, and produce (a) the `asleap -C ... -R ...` arguments and (b) a valid
`hashcat -m 5500` hash line. Explain what each of the two values is.

### Exercise 5 — Crack the password offline (recover the flag)

Using the wordlist, crack the captured exchange with `asleap` and/or `hashcat -m 5500`.

**Success condition:** you recover the **plaintext password of `j.reyes`** (the flag) and both tools
agree on it. Explain, in one sentence, why this offline attack succeeds — i.e. the three properties of
MSCHAPv2 that make it crackable. State what this password would represent on a real corporate network.

### Exercise 6 — (OPTIONAL, hardware + isolated-lab only) the live evil twin

> **Legal + hardware gate.** Only with an AP, a RADIUS server, and a client device **you own**, in an
> RF-isolated space, experimenting on your own credentials. Capturing anyone else's EAP credentials is
> illegal. Do not deploy this against people. This exercise has no turnkey phishing kit by design.

Using `hostapd-wpe` or `eaphammer`, stand up a rogue AP advertising `PEN210-CORP` with a rogue RADIUS
behind it that presents an untrusted certificate. Connect **your own** test client twice: once
configured like `eapol_test_secure.conf` (validates the cert) and once like
`eapol_test_insecure.conf` (does not).

**Success condition:** the secure client **refuses** (logs a server-certificate/TLS failure and sends
no credential); the insecure client completes inner MSCHAPv2 and the rogue RADIUS logs a
challenge/response in the same format as `hostapd-wpe.log`. Crack that live-captured value with the
Exercise 5 method to confirm it matches your own test password. Tear down the rogue AP immediately
afterwards.

## Teardown / reset

```bash
# stop and remove the RADIUS container
cd freeradius && docker compose down && cd ..
# remove exported CA and generated artifacts
rm -f freeradius/ca.pem eap-exchange.pcap hostapd-wpe.log wordlist.txt hash.txt
# if you did Exercise 6, stop the rogue AP and restore your adapter to managed mode
sudo airmon-ng stop wlan0mon 2>/dev/null
```

To start over, re-run `python3 generate_enterprise_lab.py` — the output is deterministic, so you get an
identical capture and credential every time.
