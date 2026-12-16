# WiFi Security

Course: SEC-100 (Cybersecurity Essentials) · Module 30 · Level 100 (OSCC-SEC)

**Official description:** *An introduction to wireless terminology and configurations, and how to
troubleshoot and defend wireless networks.*

Wired Ethernet keeps a secret well: to read the traffic, you usually have to be plugged into the same
switch. Wi-Fi throws that secret into the air. Every frame a laptop or phone sends over 802.11 is a
radio broadcast that anyone with a cheap adapter and a line of sight can hear. That single physical
fact — **the medium is shared and public** — is the root of almost every wireless security problem,
and it is why Wi-Fi leans so heavily on encryption that wired networks can often skip.

This module builds a working mental model of how Wi-Fi works and how its security evolved. We start
with the vocabulary (SSID, BSSID, channels, beacons, association) and the broadcast nature of radio.
Then we walk the history of Wi-Fi security — **WEP** (thoroughly broken), **WPA/WPA2-Personal** (the
4-way handshake and the offline-cracking risk of a weak passphrase), **WPA2-Enterprise** (802.1X / EAP
/ RADIUS), and **WPA3** (SAE / Dragonfly). We cover the common threats at an *awareness* level — rogue
APs and evil twins, deauthentication, passphrase cracking, WPS weakness, open-network sniffing — and
we finish with how to defend and monitor a wireless network.

This is a **Level 100 introduction**. We keep offensive detail conceptual on purpose. OffSec's
**PEN-210 (Wireless Network Attacks, OSWP)** is the full hands-on course for actually capturing
handshakes, cracking them, and building rogue APs with Aircrack-ng and Kismet — this module points you
there for depth. Everything here that touches a real radio is **own-equipment-only and legal-targets-
only**: you may test the AP and devices *you own*, and nothing else.

Module 10 (Networking Fundamentals) gave you Ethernet, IP, TCP/UDP and how to read a packet with
`tshark`. We assume that here: Wi-Fi replaces the bottom two layers (physical + data-link) with radio
and 802.11 frames, and everything above — IP, TCP, HTTP — rides on top exactly as before.

---

## Learning objectives

By the end of this module you will be able to:

1. **Explain how 802.11 works at a basic level**: define SSID, BSSID, channel, beacon, probe,
   authentication and association, and explain the client's discovery-to-connected lifecycle.
2. **Describe why the RF broadcast medium matters for security** — why anyone in range can passively
   listen, why there is no cable to "unplug", and why encryption is therefore essential on Wi-Fi.
3. **Trace the evolution of Wi-Fi security** — WEP, WPA/WPA2-Personal (4-way handshake), WPA2-
   Enterprise (802.1X/EAP/RADIUS) and WPA3 (SAE) — and state what each fixed and what weakness remains.
4. **Explain the offline-cracking risk of WPA2-PSK**: why capturing one 4-way handshake lets an
   attacker guess the passphrase *offline*, and why passphrase strength is the whole defence.
5. **Recognise the common wireless threats at awareness level** — rogue AP / evil twin, deauth, weak-
   passphrase cracking, WPS PIN weakness, open-network sniffing — and name a defence for each.
6. **Read a wireless capture offline** with Wireshark/`tshark`: enumerate SSIDs, BSSIDs and channels,
   classify each network's security from its beacon, spot an evil twin, and extract cleartext data.

---

## Background

### Radio, in just enough detail

Wi-Fi (the IEEE **802.11** family of standards) sends data as radio waves in unlicensed bands, chiefly
**2.4 GHz** and **5 GHz** (newer gear adds **6 GHz** with Wi-Fi 6E). Each band is divided into
**channels** — numbered slices of frequency. In 2.4 GHz the usable non-overlapping channels are
essentially 1, 6 and 11; 5 GHz has many more (36, 40, … 149, …). An access point picks a channel and
all its clients tune to it, the way everyone in a conversation has to be on the same frequency.

Two consequences follow immediately, and they define wireless security:

- **It is a broadcast medium.** A radio transmission goes out in all directions. Any adapter within
  range and tuned to the right channel receives the frame — there is no wire that decides who gets it.
  On a switched Ethernet network you usually have to be physically connected to sniff; on Wi-Fi you
  just have to be *nearby*. This is why Wi-Fi encrypts at the link layer and wired networks often do
  not.
- **It is a shared, half-duplex medium.** Only one device can transmit on a channel at a time without
  collisions, so 802.11 uses carrier sensing (CSMA/CA) and management frames to coordinate. Those
  management frames — beacons, probes, deauths — are themselves part of the attack surface.

A regular Wi-Fi adapter only hands your OS the frames addressed to it, already decrypted. To study the
raw air you put an adapter into **monitor mode**, which captures *every* 802.11 frame on a channel,
addressed to you or not. That is how wireless capture tools work — and it is a capability, like a
camera, that is only legal to point at networks you own or are authorised to test.

### The vocabulary

| Term | What it is |
|------|-----------|
| **SSID** | The network *name* you see in a Wi-Fi list, e.g. `SEC100-HOME`. Just a label; not unique and not a secret — it is broadcast in the clear. |
| **BSSID** | The *MAC address of the access point's radio* (6 bytes, e.g. `02:00:5e:00:00:01`). This is what actually identifies a specific AP. One SSID can be served by many BSSIDs (a mesh, or — suspiciously — an evil twin). |
| **AP / BSS** | The **access point** is the base station; the **Basic Service Set** is the AP plus its associated clients. An **ESS** is several APs sharing one SSID to cover a building. |
| **STA / client** | A **station** — any device that connects (laptop, phone, printer). |
| **Beacon** | A management frame the AP broadcasts ~10×/second announcing its SSID, channel, supported rates and **security** (its RSN information element). This is how your phone "sees" networks. |
| **Probe request / response** | A client can actively shout "is `SEC100-HOME` here?" (probe request); matching APs answer with a probe response. Probing leaks the names of networks a device remembers. |
| **Channel** | The frequency slice the BSS operates on. |

### How a client connects (the 802.11 lifecycle)

Before any IP traffic flows, a client and AP go through a fixed sequence of **management frames**:

```
   1. DISCOVERY     AP broadcasts beacons; client may send probe requests, AP answers.
                    (Client now knows the SSID, BSSID, channel and security.)
   2. AUTHENTICATION  Open-System "authentication" exchange (a historical formality for
                      WPA2 — the real proof of knowing the password happens later).
   3. ASSOCIATION   Client asks to join (assoc request); AP accepts (assoc response).
                    The client is now "associated" but, on a secured net, cannot yet pass traffic.
   4. KEY EXCHANGE  WPA2-PSK: the 4-way handshake proves both sides know the passphrase and
                    derives fresh session keys. (WPA3 uses SAE here; Enterprise uses 802.1X/EAP.)
   5. DATA          Encrypted data frames flow. IP/TCP/HTTP ride inside them.
```

The important security idea: **steps 1–3 are unencrypted and unauthenticated on most networks.**
Beacons, probes, auth and association frames are sent in the clear, and classic management frames are
not cryptographically protected — which is exactly what deauthentication attacks and evil twins abuse.

### The evolution of Wi-Fi security

Wi-Fi security is a story of each generation fixing the last one's break.

**WEP (Wired Equivalent Privacy), 1999 — broken, do not use.**
WEP tried to make Wi-Fi "as private as a wire" using the RC4 stream cipher with a short (24-bit)
Initialization Vector (IV). The IV is too small, so it repeats on a busy network; repeated IVs leak
keystream, and the **FMS** and later **PTW** attacks recover the key from a few tens of thousands of
frames — minutes of traffic. WEP is considered equivalent to **no encryption**. In a capture you
recognise WEP because the beacon sets the *Privacy* bit but carries **no RSN element**.

**WPA (2003) — a stopgap.**
WPA bolted TKIP onto existing WEP hardware as a bridge while 802.11i was finished. It was better than
WEP but TKIP has its own weaknesses and is now deprecated.

**WPA2 (2004) — the long-time standard.**
WPA2 implements the full **802.11i** standard with **CCMP (AES)**, a genuinely strong cipher. It comes
in two flavours:

- **WPA2-Personal (WPA2-PSK)** — everyone shares one **Pre-Shared Key** (the Wi-Fi password). When a
  client joins, the client and AP run the **4-way handshake** (four EAPOL-Key messages, M1–M4) to
  prove they both know the PSK and to derive fresh per-session keys. The handshake is the heart of the
  risk below.
- **WPA2-Enterprise** — no shared password. Each user authenticates individually via **802.1X/EAP** to
  a **RADIUS** server (see the walkthrough). In a capture, Enterprise beacons advertise the 802.1X AKM
  suite instead of PSK.

**The WPA2-PSK offline-cracking risk.** The 4-way handshake does **not** send the passphrase, but the
messages contain enough material (two nonces, the MACs, and a MIC computed with a key derived from the
passphrase) that an attacker who **captures one handshake** can, *entirely offline*, guess passphrases:
for each candidate, derive the key, recompute the MIC, and check if it matches. No further contact
with the network is needed — it is a password-guessing race run on the attacker's own hardware with
tools like `aircrack-ng` or `hashcat`. Modern GPUs test billions of candidates. Therefore:

> On WPA2-PSK, your *only* real defence against offline cracking is a **long, random passphrase**. A
> dictionary word or a short password will fall; a 16+ character random one is currently infeasible to
> brute-force. (And because everyone shares the PSK, anyone who knows it — or cracks it — can decrypt
> the others' traffic once they capture that client's handshake.)

To force a handshake into a capture, attackers often send a **deauthentication** frame to knock a
client off; it reconnects automatically and replays the handshake. That is why deauth and PSK cracking
go together.

**WPA3 (2018) — closing the offline-cracking door.**
WPA3-Personal replaces the PSK handshake with **SAE (Simultaneous Authentication of Equals)**, a
password-authenticated key exchange based on the **Dragonfly** handshake. The key property is
**forward secrecy and resistance to offline dictionary attacks**: capturing an SAE exchange does *not*
give an attacker material they can grind offline, because SAE requires live interaction with the AP
for each guess (which the AP can rate-limit and detect). WPA3 also mandates **Protected Management
Frames (PMF / 802.11w)**, which cryptographically protect deauth/disassoc frames and largely kill the
classic deauth attack, and adds **Opportunistic Wireless Encryption (OWE)** to encrypt even "open"
networks. WPA3 is not flawless — the *Dragonblood* research found side-channel and downgrade issues in
early implementations, since patched — but it is a large step up from WPA2-PSK. In a capture, WPA3-SAE
beacons advertise the SAE AKM suite and set PMF-required.

```
   WEP        WPA(TKIP)     WPA2-CCMP(AES)              WPA3-SAE
   1999  -->  2003     -->  2004                  -->   2018
   RC4,       stopgap       strong cipher, but          offline-crack-resistant
   broken     for old HW    PSK handshake is             handshake (SAE), PMF
              (deprecated)  offline-crackable            mandatory, OWE for open
```

### Why the threats exist (awareness level)

| Threat | One-line explanation |
|--------|----------------------|
| **Open-network sniffing** | An open network has *no* link-layer encryption, so any nearby adapter reads every frame in cleartext. Public/guest Wi-Fi is the classic case. |
| **Weak-passphrase cracking** | Capture one WPA2-PSK handshake, then guess the passphrase offline. Defence = a long random passphrase (or WPA3). |
| **Rogue AP / evil twin** | An attacker stands up an AP broadcasting a *legitimate SSID* (same name) on a different BSSID, often open or with a captive portal, to lure clients into connecting to them instead. A device that "remembers" the network may auto-join. |
| **Deauthentication (deauth)** | On networks without PMF, forged management frames evict a client. Used to force a handshake, to cause denial of service, or to push a client onto an evil twin. |
| **WPS PIN weakness** | Wi-Fi Protected Setup's 8-digit PIN is checked in two halves and the last digit is a checksum, cutting the real space to ~11,000 guesses — brute-forceable (Reaver/Pixie-Dust) regardless of how strong the WPA2 passphrase is. Disable WPS. |

---

## Technique walkthroughs

> These are *conceptual* walkthroughs for a Level 100 course. The only commands you actually run in
> this module are **read-only, offline analysis** of a synthetic capture you generate yourself (see the
> lab). Nothing here attacks a real network. For the live, hands-on versions — monitor mode, capturing
> real handshakes, cracking, rogue APs — work through **PEN-210 (OSWP)** on equipment you own.

### Walkthrough 1 — Reading a beacon to classify a network's security

Everything you need to tell Open from WEP from WPA2 from WPA3 is in the beacon frame, in the clear. The
two things to read are the **Privacy capability bit** and the **RSN (Robust Security Network) element
(element ID 48)**:

- **Open** — Privacy bit *clear*, no RSN element. No link-layer encryption at all.
- **WEP** — Privacy bit *set*, but *no RSN element* (WEP predates RSN). This signature = legacy WEP.
- **WPA2/WPA3** — Privacy bit set *and* an RSN element present. Inside the RSN element, the **AKM
  (Authentication and Key Management) suite** tells you which:
  - AKM `00-0F-AC:2` = **PSK** → WPA2-Personal.
  - AKM `00-0F-AC:1` = **802.1X** → WPA2-Enterprise.
  - AKM `00-0F-AC:8` = **SAE** → WPA3-Personal. (WPA3 also sets the PMF-required bit in RSN caps.)

With `tshark` you can pull these fields straight out of the beacons of a capture:

```bash
tshark -r wifi-lab.pcap -Y "wlan.fc.type_subtype==0x08" \
  -T fields -e wlan.ssid -e wlan.bssid -e wlan.ds.current_channel \
  -e wlan.fixed.capabilities.privacy -e wlan.rsn.akms.type
```

Expected shape of the output (one row per beacon): an SSID, a BSSID, a channel, `True`/`False` for
Privacy, and an AKM type number (`2`=PSK, `1`=802.1X, `8`=SAE; blank + Privacy `True` = WEP; blank +
Privacy `False` = Open). That single command is enough to build a table of every network and its
security.

### Walkthrough 2 — The 4-way handshake and why it is the prize

When a client joins WPA2-PSK, after association both sides already know the PSK; the 4-way handshake
derives *fresh* keys and proves possession without transmitting the password:

```
   M1  AP  -> STA   ANonce (AP's random nonce)
   M2  STA -> AP    SNonce (client's nonce) + MIC    <- enough to start cracking
   M3  AP  -> STA   install keys + MIC
   M4  STA -> AP    ack + MIC
```

In a capture these are four **EAPOL-Key** frames. The attacker's interest is that M2 (plus the nonces
and MACs) lets them recompute the MIC for any guessed passphrase offline. You will find and label
M1–M4 in the lab; you will *not* crack anything (the lab's MICs are fabricated and the exercise is
classification, not cracking). Cracking a handshake you captured from **your own** AP is a PEN-210
exercise.

### Walkthrough 3 — WPA2-Enterprise (802.1X / EAP / RADIUS), conceptually

Enterprise Wi-Fi removes the shared password entirely. Three roles:

```
   Supplicant (client)  <-->  Authenticator (AP)  <-->  Authentication server (RADIUS)
```

- The **supplicant** is the connecting device; the **authenticator** is the AP, which blocks all
  traffic except the authentication exchange until the user is verified; the **authentication server**
  (usually **RADIUS**) makes the actual decision.
- They speak **EAP (Extensible Authentication Protocol)**, wrapped in **EAPOL** over the air and in
  RADIUS on the wire. Common methods: **PEAP** and **EAP-TTLS** (username/password inside a TLS
  tunnel) and **EAP-TLS** (mutual certificates — the strongest, no password to phish or crack).
- Why it is better: each user has their own credentials, so there is no single shared key to leak or
  crack offline, you can revoke one user, and you get per-user logging. The catch is that a *misconfigured*
  supplicant that does not validate the RADIUS server's certificate can be lured to a rogue AP and leak
  its credentials — so certificate validation matters.

### Walkthrough 4 — Rogue AP / evil twin, conceptually

An **evil twin** is an AP the attacker runs that advertises a *legitimate network's SSID*. Clients —
especially those configured to auto-connect to a remembered name — may associate with it instead of
the real AP, letting the attacker run a captive portal to phish the passphrase, or man-in-the-middle
traffic. The tell in a capture is **two BSSIDs claiming the same SSID**, typically on different
channels and often with *weaker* security (e.g. the twin is open while the real one is WPA2). You will
hunt exactly this in the lab. Detecting and building these on your own gear is core PEN-210 material.

---

## Tools reference

Read-only analysis tools you use in this module (offline, on your own capture):

| Tool | Version | Purpose | One-line example |
|------|---------|---------|------------------|
| `scapy` | `2.6.1` | Craft the synthetic 802.11 capture (lab generator only) | `python3 generate_wifi_capture.py wifi-lab.pcap` |
| `tshark` | 4.x+ | Filter and field-extract from a capture on the CLI | `tshark -r wifi-lab.pcap -Y "wlan.fc.type_subtype==0x08" -T fields -e wlan.ssid -e wlan.bssid` |
| Wireshark | 4.x+ | GUI analysis; add column `wlan.fc.type_subtype` to see every frame's role | open `wifi-lab.pcap`, filter `wlan.fc.type==0` |

Useful Wireshark/`tshark` display filters for 802.11:

| Filter | Shows |
|--------|-------|
| `wlan.fc.type==0` / `==1` / `==2` | management / control / data frames |
| `wlan.fc.type_subtype==0x08` | beacons |
| `wlan.fc.type_subtype==0x04` / `0x05` | probe requests / responses |
| `eapol` | the 4-way handshake (EAPOL-Key) frames |
| `wlan.ssid` , `wlan.bssid` , `wlan.ds.current_channel` | name, AP MAC, channel |
| `wlan.rsn.akms.type` | AKM suite (2=PSK, 1=802.1X, 8=SAE) |
| `wlan.fixed.capabilities.privacy` | the Privacy bit (WEP vs open vs RSN) |

Live-radio tools (for awareness; used in **PEN-210**, on your own equipment only): `airmon-ng` /
`airodump-ng` / `aireplay-ng` / `aircrack-ng` (the Aircrack-ng suite), `kismet`, `hcxdumptool`,
`hashcat`. This module does **not** run them.

---

## Common pitfalls

- **Confusing SSID with BSSID.** The SSID is a name and is neither unique nor secret. The BSSID (the
  AP's MAC) identifies a specific radio. "Same SSID, two BSSIDs" is the whole signature of an evil twin
  — if you only look at names you will miss it.
- **Thinking a "hidden" SSID is security.** Not broadcasting the SSID hides the name from casual lists,
  but clients that know the name probe for it in the clear, and the network's presence is obvious from
  its BSSID. It is obscurity, not security.
- **Trusting the Privacy bit alone.** A set Privacy bit with no RSN element means *WEP*, which is as
  good as open. "It has a password" does not mean "it is safe" — WEP and WPS-enabled WPA2 both have
  passwords and both fall quickly.
- **Assuming WPA2-PSK is safe with any password.** The cipher (AES-CCMP) is strong, but a weak
  passphrase is crackable offline from a single captured handshake. The cipher is not the weak link —
  the passphrase is.
- **Believing you must be "on" the network to sniff it.** On open Wi-Fi, a passive listener in range
  reads your cleartext without ever associating. Encryption in transit (HTTPS, VPN) is what actually
  protects you on untrusted Wi-Fi.
- **Pointing live tools at networks you do not own.** Monitor-mode capture, deauth and cracking against
  someone else's network are illegal in most jurisdictions. Every live exercise in wireless security is
  own-equipment-only. When in doubt, stay offline with a synthetic capture (as this lab does).

---

## Detection and mitigation

Because the medium is public, wireless defence is about **strong cryptography**, **removing weak
options**, and **watching the air** for the attacks that cryptography cannot prevent.

**Harden the encryption.**
- **Prefer WPA3** (SAE) where client and AP support it; use **WPA3/WPA2 transition mode** only while
  you still have legacy clients, and plan to drop WPA2-only. WPA3 resists offline passphrase cracking
  and mandates PMF.
- On **WPA2-Personal**, use a **long, random passphrase** (16+ characters, not a dictionary word or
  anything guessable). This is the single most important control for home/small networks, because it is
  the only thing standing between a captured handshake and a cracked network.
- **Disable WEP and WPA/TKIP entirely.** If a device can only do WEP or WPA1, it should not be on the
  network.

**Use 802.1X for anything enterprise.**
- Deploy **WPA2/WPA3-Enterprise (802.1X/EAP)** with per-user credentials and a RADIUS server, ideally
  **EAP-TLS** (certificates, nothing to phish). Enterprise removes the shared-key problem and gives
  per-user revocation and logging.
- Ensure supplicants **validate the RADIUS server certificate** (pin the CA/server name), or an evil
  twin can harvest credentials.

**Remove easy wins for the attacker.**
- **Disable WPS.** The PIN method is brute-forceable (~11,000 effective guesses) regardless of
  passphrase strength.
- **Enable Protected Management Frames (PMF / 802.11w).** Mandatory in WPA3; enable it on WPA2 where
  supported. It authenticates deauth/disassoc frames and defeats the classic deauth attack.
- **Use client isolation** (AP/station isolation) on guest and public networks so associated clients
  cannot reach each other — containment if one device is hostile.
- **Segment wireless** off the trusted LAN: put guest Wi-Fi and untrusted IoT on their own VLAN/SSID
  with firewall rules, so a compromised wireless client cannot pivot into critical systems.

**Protect the traffic above the link layer.**
- On **untrusted/open Wi-Fi, use a VPN**, and rely on **HTTPS/TLS** everywhere. End-to-end encryption
  means that even a passive sniffer or an evil twin sees only ciphertext. This is the practical defence
  for coffee-shop Wi-Fi: assume the link layer is compromised and encrypt above it.

**Monitor the air (wireless IDS / rogue-AP detection).**
- Run a **Wireless Intrusion Detection/Prevention System (WIDS/WIPS)** — standalone sensors or built
  into enterprise AP controllers — to detect and alert on:
  - **Rogue / evil-twin APs**: an unexpected BSSID advertising a corporate SSID, or your SSID appearing
    on a channel/BSSID you do not operate.
  - **Deauth/disassoc floods**: a burst of management frames, especially where PMF should be in force.
  - **Unknown clients / spoofed MACs** and probe patterns.
- Maintain an **inventory of your authorised BSSIDs** so "same SSID, foreign BSSID" stands out
  immediately — exactly the evil-twin signature you detect by hand in the lab.
- Keep AP **firmware patched** (WPS, KRACK-era WPA2 key-reinstallation fixes, Dragonblood fixes) and
  review AP logs for repeated auth failures and deauth activity.

The lab's analytical skills — enumerate BSSIDs, classify security from the RSN element, flag a
duplicate-SSID/foreign-BSSID pair — are precisely what a WIDS automates and what a defender verifies by
hand during an incident.

---

## Key takeaways

- Wi-Fi's defining security fact is that **the radio medium is a public broadcast** — anyone in range
  can listen — so link-layer encryption is essential, unlike on switched Ethernet.
- **SSID** is a name (not secret, not unique); **BSSID** is the AP's MAC and identifies a specific
  radio. The discovery → auth → association → key-exchange → data lifecycle happens over management
  frames, most of which are unencrypted.
- Security evolved **WEP (broken) → WPA (stopgap) → WPA2-CCMP (strong cipher, but PSK handshake is
  offline-crackable) → WPA3-SAE (resists offline cracking, mandates PMF)**.
- On **WPA2-PSK**, capturing one 4-way handshake enables **offline** passphrase guessing; a long random
  passphrase is the only real defence. **WPA2-Enterprise (802.1X)** removes the shared key; **WPA3**
  removes the offline-cracking opportunity.
- Awareness-level threats: **rogue AP/evil twin** (same SSID, different BSSID), **deauth** (forged
  management frames), **weak-passphrase cracking**, **WPS PIN brute force**, **open-network sniffing**.
- Defend with **WPA3 or strong WPA2 passphrases, 802.1X for enterprise, WPS off, PMF on, client
  isolation, segmentation, a VPN on untrusted Wi-Fi, and WIDS/rogue-AP monitoring**.
- This is an introduction; **PEN-210 (OSWP)** is the hands-on wireless-attack course. Everything that
  touches a real radio is **own-equipment-only and legal**.

---

## Further reading

Public references only.

- IEEE **802.11-2020** — the consolidated 802.11 standard (frame formats, management frames, RSN).
- IEEE **802.11i-2004** — the amendment that defined RSN / WPA2 (CCMP, 4-way handshake).
- IEEE **802.11w-2009** — Protected Management Frames (PMF).
- Wi-Fi Alliance — **WPA3 Specification** and **Opportunistic Wireless Encryption (OWE)**
  overview (wi-fi.org).
- **IETF RFC 3748** — Extensible Authentication Protocol (EAP); **RFC 2865** — RADIUS.
- Fluhrer, Mantin, Shamir, *Weaknesses in the Key Scheduling Algorithm of RC4* (2001) — the WEP break.
- Vanhoef & Piessens, *Key Reinstallation Attacks (KRACK)* (2017) — WPA2 handshake flaw, since patched.
- Vanhoef & Ronen, *Dragonblood: Analysing WPA3's SAE Handshake* (2019).
- **NIST SP 800-153** — Guidelines for Securing Wireless Local Area Networks (WLANs).
- **MITRE ATT&CK**: T1557 (Adversary-in-the-Middle), T1040 (Network Sniffing), T1200 (Hardware
  Additions — rogue devices).
- **OffSec PEN-210 (OSWP)** — Wireless Network Attacks: the full hands-on wireless course this module
  introduces.
