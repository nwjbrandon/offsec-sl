# Answers: WiFi Security

Course: SEC-100 (Cybersecurity Essentials) · Module 30 · Level 100 (OSCC-SEC)

Worked solutions for `lab/README.md`. Do the lab first — this spoils every answer. All commands are
**read-only, offline** analysis of `wifi-lab.pcap`, the capture you generate with
`generate_wifi_capture.py` (scapy 2.6.1). Frame numbers below assume the capture is built from the
unmodified generator; if you edited it, your numbers may differ but the method is identical.

Generate the capture first (from `lab/`):

```bash
python3 generate_wifi_capture.py          # [+] wrote 38 frames to wifi-lab.pcap
```

---

## Exercise 1 — Frame census

Count frames by top-level type. In 802.11, `wlan.fc.type` is `0` = management, `1` = control,
`2` = data.

```bash
tshark -r wifi-lab.pcap -T fields -e wlan.fc.type | sort | uniq -c
```

```
  19 0      <- management
  13 1      <- control
   6 2      <- data
```

**38 frames total: 19 management, 13 control, 6 data.**

*Reasoning.* **Management** frames (beacons, probes, auth, association) build and maintain the
connection — they are the "paperwork" of joining a network, and most of them are sent in the clear.
**Control** frames (here, acknowledgements) just regulate access to the shared air. **Data** frames
carry the actual payload (IP/TCP/HTTP). On a quiet capture like this, beacons dominate the management
count because every AP broadcasts them continuously — twelve of the nineteen management frames are the
two beacon rounds from the six APs.

---

## Exercise 2 — Enumerate the networks

Everything is in the beacons (`wlan.fc.type_subtype==0x08`). Pull name, BSSID and channel:

```bash
tshark -r wifi-lab.pcap -Y "wlan.fc.type_subtype==0x08" \
  -T fields -e wlan.ssid -e wlan.bssid -e wlan.ds.current_channel | sort -u
```

```
SEC100-HOME     02:00:5e:00:00:01   6
SEC100-GUEST    02:00:5e:00:00:02   1
SEC100-LEGACY   02:00:5e:00:00:03   1
SEC100-CORP     02:00:5e:00:00:04   36
SEC100-SECURE   02:00:5e:00:00:05   149
SEC100-HOME     02:00:5e:de:ad:11   11
```

**Six distinct access points** (six distinct BSSIDs), but only **five distinct SSIDs** —
`SEC100-HOME` appears on *two* BSSIDs. The decoded SSID column already reads as text with modern
tshark; if yours shows hex, `5345433130302d484f4d45` is just the ASCII bytes of `SEC100-HOME`.

*Reasoning.* Count access points by **BSSID**, never by SSID. The SSID is only a name — it is neither
unique nor a secret, and it is broadcast in every beacon. The BSSID (the AP radio's MAC) is what
actually identifies a specific access point. That the count differs (6 BSSIDs vs 5 names) is the first
hint of Exercise 4.

---

## Exercise 3 — Classify each network's security

Read the Privacy bit and the RSN element straight from the beacons:

```bash
tshark -r wifi-lab.pcap -Y "wlan.fc.type_subtype==0x08" \
  -T fields -e wlan.ssid -e wlan.bssid \
  -e wlan.fixed.capabilities.privacy -e wlan.rsn.akms.type | sort -u
```

```
SEC100-HOME    02:00:5e:00:00:01   True    2       <- Privacy + RSN AKM 2 (PSK)   = WPA2-Personal
SEC100-GUEST   02:00:5e:00:00:02   False           <- no Privacy, no RSN          = Open
SEC100-LEGACY  02:00:5e:00:00:03   True            <- Privacy set, NO RSN element = WEP
SEC100-CORP    02:00:5e:00:00:04   True    1       <- Privacy + RSN AKM 1 (802.1X)= WPA2-Enterprise
SEC100-SECURE  02:00:5e:00:00:05   True    8       <- Privacy + RSN AKM 8 (SAE)   = WPA3-Personal
SEC100-HOME    02:00:5e:de:ad:11   False           <- no Privacy, no RSN          = Open (!)
```

| SSID | BSSID | Security | Read from |
|------|-------|----------|-----------|
| SEC100-HOME | …00:00:01 | **WPA2-Personal (PSK)** | Privacy set + RSN AKM type `2` (PSK) |
| SEC100-GUEST | …00:00:02 | **Open** | Privacy clear, no RSN element |
| SEC100-LEGACY | …00:00:03 | **WEP** | Privacy set but **no RSN element** (the WEP signature) |
| SEC100-CORP | …00:00:04 | **WPA2-Enterprise** | Privacy set + RSN AKM type `1` (802.1X) |
| SEC100-SECURE | …00:00:05 | **WPA3-Personal (SAE)** | Privacy set + RSN AKM type `8` (SAE) |
| SEC100-HOME | …de:ad:11 | **Open** | Privacy clear, no RSN element |

Confirm WPA3's Protected Management Frames requirement on `SEC100-SECURE`:

```bash
tshark -r wifi-lab.pcap -Y "wlan.bssid==02:00:5e:00:00:05 && wlan.fc.type_subtype==0x08" \
  -T fields -e wlan.rsn.capabilities.mfpr -e wlan.rsn.capabilities.mfpc | head -1
# -> True   True      (MFPR = PMF required, MFPC = PMF capable)
```

*Reasoning.* The two tells are (1) the **Privacy** capability bit and (2) the presence and contents of
the **RSN element (ID 48)**. Open sets neither. WEP sets Privacy but has no RSN (it predates RSN) — so
"Privacy on, no RSN" is the unmistakable legacy-WEP signature. WPA2/WPA3 set Privacy *and* carry an
RSN element whose **AKM suite** disambiguates them: `2`=PSK (WPA2-Personal), `1`=802.1X
(WPA2-Enterprise), `8`=SAE (WPA3). WPA3 additionally sets MFPR, because WPA3 mandates PMF.

---

## Exercise 4 — Find the rogue / evil-twin AP

From Exercises 2–3, `SEC100-HOME` is advertised by two BSSIDs:

| BSSID | Channel | Security | Verdict |
|-------|---------|----------|---------|
| `02:00:5e:00:00:01` | 6 | WPA2-Personal | **Legitimate** home AP |
| `02:00:5e:de:ad:11` | 11 | **Open** | **Evil twin** |

```bash
tshark -r wifi-lab.pcap -Y 'wlan.ssid=="SEC100-HOME" && wlan.fc.type_subtype==0x08' \
  -T fields -e wlan.bssid -e wlan.ds.current_channel \
  -e wlan.fixed.capabilities.privacy | sort -u
# 02:00:5e:00:00:01   6    True
# 02:00:5e:de:ad:11   11   False
```

**The evil twin is `02:00:5e:de:ad:11` on channel 11.**

*Reasoning.* The signature of an evil twin is **one SSID, two BSSIDs**. The attacker copies the
*name* (the only thing a user sees) but cannot use the real AP's MAC, so a different BSSID appears. The
giveaways that `…de:ad:11` is the impostor rather than a legitimate second AP of a mesh:

- it is on a **different channel** (11 vs the real AP's 6);
- it is **Open** — *weaker* than the real `SEC100-HOME`, which is WPA2. A real network operator would
  not stand up an open clone of their protected network. An open twin lets the attacker skip the
  passphrase entirely and run a captive portal to phish it.

A client configured to auto-join "SEC100-HOME" could associate with the open twin — which is why, in
the capture, **both** BSSIDs answer the client's probe for `SEC100-HOME` (frames 15 and 17):

```bash
tshark -r wifi-lab.pcap -Y "wlan.fc.type_subtype==0x05" -T fields -e frame.number -e wlan.bssid
# 15   02:00:5e:00:00:01     <- the real AP answers
# 17   02:00:5e:de:ad:11     <- so does the evil twin
```

This duplicate-SSID / foreign-BSSID check is exactly what a WIDS automates and what you verify by hand
during an incident.

---

## Exercise 5 — Find the handshake and the connection it belongs to

Find the EAPOL-Key frames of the 4-way handshake:

```bash
tshark -r wifi-lab.pcap -Y "eapol" -T fields -e frame.number -e wlan.sa -e wlan.da
```

```
27   02:00:5e:00:00:01   02:00:5e:22:00:07     <- M1 (AP  -> STA)
29   02:00:5e:22:00:07   02:00:5e:00:00:01     <- M2 (STA -> AP)
31   02:00:5e:00:00:01   02:00:5e:22:00:07     <- M3 (AP  -> STA)
33   02:00:5e:22:00:07   02:00:5e:00:00:01     <- M4 (STA -> AP)
```

**M1–M4 are frames 27, 29, 31, 33.** They belong to **SEC100-HOME, the legitimate WPA2 AP
`02:00:5e:00:00:01`**, and the client station **`02:00:5e:22:00:07`**. The management frames that lead
up to it are the open-system authentication (frames 19, 21) and the association request/response
(frames 23, 25):

```bash
tshark -r wifi-lab.pcap -Y "wlan.fc.type==0 && (wlan.fc.type_subtype==0x0b || \
  wlan.fc.type_subtype==0x00 || wlan.fc.type_subtype==0x01)" \
  -T fields -e frame.number -e wlan.fc.type_subtype
# 19  0x000b  auth request   (STA -> AP)
# 21  0x000b  auth response  (AP -> STA)
# 23  0x0000  assoc request
# 25  0x0001  assoc response
```

So the full lifecycle is: beacons → probe/probe-resp (13/15) → auth (19/21) → assoc (23/25) → 4-way
handshake (27/29/31/33) → data (35).

*Reasoning / why the attacker wants it.* The 4-way handshake never transmits the passphrase, but M2
carries the client nonce and a **MIC** computed with a key *derived from the passphrase*. An attacker
who captures the handshake can then, **entirely offline**, try candidate passphrases — derive the key,
recompute the MIC, and check for a match — on their own hardware at billions of guesses per second. No
further contact with the network is needed. That is why a captured handshake equals "a crackable
password" on WPA2-PSK, and why a long random passphrase (or WPA3) is the defence. **We do not crack
anything here** — the lab's MICs are fabricated and the skill being practised is classification, not
cracking. Cracking a handshake from *your own* AP is a PEN-210 exercise.

---

## Exercise 6 — Extract the marker

There are two data frames; find the one carrying readable text:

```bash
tshark -r wifi-lab.pcap -Y "wlan.fc.type==2 && wlan.fc.subtype==8" \
  -T fields -e frame.number -e wlan.bssid -e data.data
# 35   02:00:5e:00:00:01   6c61622d75706c696e6b2d30303031                  (SEC100-HOME, WPA2)
# 37   02:00:5e:00:00:02   5345433130307b72665f31735f615f62726f...         (SEC100-GUEST, open)
```

Decode the frame-37 payload (or just `strings wifi-lab.pcap | grep SEC100{`):

```bash
echo 5345433130307b72665f31735f615f62726f6164636173745f6d656431756d7d | xxd -r -p; echo
```

**Marker: `SEC100{rf_1s_a_broadcast_med1um}`** — sent over **SEC100-GUEST (`02:00:5e:00:00:02`), the
Open network.**

*Reasoning.* The marker frame is on the **open** network, which has **no link-layer encryption**, so
its payload is cleartext that any adapter in radio range can read — no password, no association needed.
Frame 35 (`lab-uplink-0001`) is on the WPA2 `SEC100-HOME`; you can read it *here* only because this
synthetic capture leaves data unencrypted for teaching. On a **real** WPA2 link that payload would be
CCMP ciphertext and unreadable without the session key. The lesson: on open/public Wi-Fi, assume
everything you send without TLS or a VPN is being read.

---

## Exercise 7 — (OPTIONAL, hardware-dependent) Live equivalent

No written solution — this runs only on **your own** AP and is read-only (beacons only). The point is
simply to confirm that the same fields you read offline (SSID, BSSID, channel, RSN AKM suite) appear
for your real router and match its admin page. Put the adapter in monitor mode, capture a few seconds
of beacons filtered to your own BSSID, read the fields exactly as in Exercise 3, then return the
adapter to managed mode. **No handshake capture, no deauthentication, no cracking** — those belong to
PEN-210, on equipment you own.

---

## Self-check quiz

1. What is the difference between an **SSID** and a **BSSID**, and which one should you count to know
   how many access points are present?
2. Why is the **RF broadcast nature** of Wi-Fi the root cause of most wireless security problems, and
   how does that differ from switched Ethernet?
3. In a beacon, how do you tell **WEP** from an **Open** network? (Both can look "password-free" or not
   — what is the precise signature of WEP?)
4. Name the **three** WPA2/WPA3 AKM suites you saw and the security each indicates:
   `00-0F-AC:2`, `00-0F-AC:1`, `00-0F-AC:8`.
5. On **WPA2-PSK**, the 4-way handshake never sends the passphrase. So why does capturing it put the
   password at risk, and what is the single most important defence?
6. What is the capture signature of an **evil twin**, and why is "same name, different BSSID, *weaker*
   security" suspicious?
7. What does **WPA3-SAE** change versus WPA2-PSK, and why does it defeat *offline* passphrase cracking?
8. What is **WPS**, and why can it be brute-forced even when the WPA2 passphrase is long and strong?
9. Give two reasons **WPA2-Enterprise (802.1X)** is stronger than WPA2-PSK for an organisation.
10. You are on open coffee-shop Wi-Fi. Name two controls that protect your traffic even though the link
    layer is unencrypted and an evil twin might be present.

### Answers

1. The **SSID** is the human-readable network *name* — not unique, not secret, broadcast in every
   beacon. The **BSSID** is the **MAC address of the AP's radio**, which identifies a specific access
   point. Count **BSSIDs** to know how many APs are present (one SSID can have several BSSIDs).
2. Radio is a **broadcast** medium: a transmission goes out in all directions and any adapter in range
   tuned to the channel receives it — there is no wire to physically control who hears it. On switched
   Ethernet you generally must be plugged into the same switch to sniff. That is why Wi-Fi *must*
   encrypt at the link layer.
3. Both set, or leave clear, the **Privacy** capability bit; the deciding factor is the **RSN element**.
   **Open** = Privacy clear, no RSN. **WEP** = Privacy **set** but **no RSN element** (WEP predates
   RSN). WPA2/WPA3 = Privacy set *and* an RSN element present. So "Privacy on, no RSN" uniquely =
   WEP (and WEP is as weak as open).
4. `00-0F-AC:2` = **PSK** → WPA2-Personal. `00-0F-AC:1` = **802.1X** → WPA2-Enterprise. `00-0F-AC:8` =
   **SAE** → WPA3-Personal.
5. The handshake's M2 carries a **MIC** computed with a key *derived from the passphrase* (plus the
   nonces and MACs). An attacker can guess passphrases **offline** — derive the key, recompute the MIC,
   check for a match — with no further contact with the network, at billions of guesses per second. The
   single most important defence is a **long, random passphrase** (or move to WPA3).
6. Signature: **one SSID advertised by two different BSSIDs**. The attacker copies the visible *name*
   but gets a different radio MAC. "Same name, different BSSID, weaker security" is suspicious because a
   legitimate operator would not run an *open* clone of their protected network — the open twin lets the
   attacker skip the passphrase and phish or MITM clients that auto-join the name.
7. WPA3-Personal replaces the PSK 4-way handshake with **SAE (Dragonfly)**, a password-authenticated
   key exchange. Capturing an SAE exchange yields **no material that can be ground offline**: each
   passphrase guess requires a fresh *live* interaction with the AP, which the AP can rate-limit and
   detect. WPA3 also mandates **PMF**. So offline dictionary attacks — WPA2-PSK's core weakness — no
   longer work.
8. **WPS (Wi-Fi Protected Setup)** is a "connect easily" feature; its 8-digit PIN is validated in two
   halves and the last digit is a checksum, cutting the effective space to ~**11,000** guesses —
   brute-forceable (Reaver / Pixie-Dust) **regardless** of passphrase strength, because it bypasses the
   passphrase. Disable WPS.
9. Any two: **no shared key** (each user has individual credentials, so nothing to crack offline that
   unlocks everyone); **per-user revocation** (disable one user without re-keying the network);
   **per-user logging/accountability**; with **EAP-TLS**, certificate-based auth with no password to
   phish or crack.
10. Any two: use a **VPN** (encrypts everything above the link layer end-to-end); rely on **HTTPS/TLS**
    for every site; avoid auto-join to open SSIDs and verify you are on the real AP; prefer a cellular
    hotspot. The theme: assume the link layer is compromised and encrypt *above* it.
