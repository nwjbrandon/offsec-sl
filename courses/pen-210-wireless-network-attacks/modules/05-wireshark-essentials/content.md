# Wireshark Essentials

Course: PEN-210 (OSWP), Module 05 · Level 200

> Previous module: *Linux Wireless Tools, Drivers, and Stacks* · Next module: *Frames and Network Interaction*

Modules 01-04 gave you the 802.11 standard, network architectures, the WEP/WPA/WPA2
encryption families, and the Linux wireless stack (`mac80211`, monitor mode, radiotap).
This module is the analyst's bench: how to read what your adapter captures. We focus on
**Wireshark and `tshark`** - filtering, dissecting 802.11, reading radiotap, relating frames,
pulling out fields, and decrypting WPA2 traffic in-tool with a known Pre-Shared Key (PSK).

Everything here is practised **offline** against a small synthetic capture you generate
yourself, so there is no RF, no monitor mode and no third-party traffic involved. The same
techniques apply unchanged to a capture you take from your own AP and adapter later.

## Learning objectives

By the end of this module you will be able to:

1. Distinguish **capture filters** (BPF, applied before frames are stored) from **display
   filters** (applied to an already-saved capture) and write both for 802.11 traffic.
2. Navigate the 802.11 dissector tree and the **radiotap** pseudo-header, and read the fields
   that matter for an assessment (type/subtype, addresses, SSID, RSN IE, channel, signal).
3. **Relate and follow** frames: track a conversation, filter by BSSID/STA, and isolate a
   4-way handshake.
4. **Decrypt WPA2-PSK (CCMP)** traffic in Wireshark/`tshark` using the passphrase, and explain
   exactly which frames Wireshark needs to do it.
5. Build **coloring rules** and **extract fields** (via columns, `tshark -T fields`, and
   "Apply as Column") to pull a value out of a decrypted frame.

## Background

### Capture path: where a filter can sit

```
   radio  ->  driver/mac80211  ->  libpcap  ->  [capture filter]  ->  .pcap on disk
                                                                          |
                                                                   [display filter]  ->  what you see
```

A **capture filter** is a Berkeley Packet Filter (BPF) expression evaluated in the kernel as
frames arrive. It decides what is *written to disk*; anything it drops is gone forever. Capture
filters are fast and use a terse syntax (`type mgt subtype beacon`, `wlan host aa:bb:..`).

A **display filter** is evaluated by Wireshark's dissectors over frames already in the capture.
It is far more expressive (`wlan.fc.type_subtype == 0x08`, `eapol`, `wlan.ssid == "PEN210-LAB"`)
and is non-destructive - you can change it freely. The two syntaxes are **not** interchangeable.

| | Capture filter | Display filter |
|---|---|---|
| Syntax | BPF (`tcpdump`-style) | Wireshark display filter language |
| When | Before frames hit disk | After, on the saved capture |
| Destructive? | Yes - dropped frames are lost | No |
| Example | `wlan type mgt subtype beacon` | `wlan.fc.type_subtype == 0x08` |
| `tshark` flag | `-f "..."` | `-Y "..."` |

For analysis you almost always want a **broad capture filter** (or none) and **narrow display
filters**, so you never discard a frame you later wish you had kept.

### Radiotap: the capture-time pseudo-header

Frames captured in monitor mode are usually prefixed with a **radiotap** header - metadata the
driver adds that is not part of the over-the-air frame: channel/frequency, data rate, antenna
signal (dBm), FCS status, MCS/VHT/HE info. It is variable-length and self-describing via a
"present flags" bitmap. In Wireshark it appears as the `radiotap` tree above the `wlan` tree.
Useful display fields include `radiotap.dbm_antsignal` (signal strength, for locating an AP or
rogue) and `radiotap.channel.freq`. Other link-layer encapsulations exist (e.g. the older
`prism` header, or plain `802.11` with no pseudo-header); radiotap is the modern default on Linux.

### The 802.11 dissector tree

Wireshark splits every 802.11 frame into a familiar hierarchy. The key field to learn is
`wlan.fc.type_subtype`, a single byte combining the two-bit **type** and four-bit **subtype**:

| Frame | `type_subtype` | Meaning |
|-------|----------------|---------|
| Beacon | `0x08` | Management, advertises a BSS |
| Probe request / response | `0x04` / `0x05` | Management, active discovery |
| Authentication | `0x0b` | Management, open-system or SAE |
| Association request / response | `0x00` / `0x01` | Management, join the BSS |
| Deauthentication | `0x0c` | Management, eviction |
| ACK | `0x1d` | Control |
| QoS Data / Data | `0x28` / `0x20` | Data, carries the payload |

Addresses are `wlan.sa` (source), `wlan.da` (destination), `wlan.ta`/`wlan.ra` (transmitter/
receiver) and `wlan.bssid`. Which of the four address fields means what depends on the
To-DS / From-DS bits (`wlan.fc.tods`, `wlan.fc.fromds`) - a point module 06 expands on.

### WPA2-PSK and what Wireshark needs to decrypt it

WPA2-Personal protects data with **CCMP (AES-128-CCM)**. The per-session key is not the
passphrase; it is derived through a chain:

```mermaid
flowchart TD
    PW["Passphrase + SSID"] -->|PBKDF2-SHA1, 4096 iters| PMK["PMK (256-bit)"]
    PMK -->|PRF over MACs + nonces| PTK["PTK (384-bit)"]
    PTK --> KCK["KCK - confirms the handshake (EAPOL MIC)"]
    PTK --> KEK["KEK - wraps the GTK"]
    PTK --> TK["TK (128-bit) - encrypts data (CCMP)"]
```

- **PMK** = `PBKDF2(HMAC-SHA1, passphrase, SSID, 4096, 32)`. Note the SSID is the salt - the
  same passphrase on a different SSID gives a different PMK.
- The **4-way handshake** (four EAPOL-Key frames) exchanges two random nonces: the **ANonce**
  (from the AP, in messages 1 and 3) and the **SNonce** (from the station, in message 2).
- **PTK** = `PRF-384(PMK, "Pairwise key expansion", min/max(AP,STA MACs) || min/max(ANonce,SNonce))`.
  It is split into **KCK** (verifies the EAPOL MIC), **KEK** (encrypts the group key), and
  **TK** (the actual CCMP data key).

To decrypt in Wireshark you therefore need **three things in the capture or settings**:

1. the **passphrase** (you type it), and the **SSID** (so Wireshark can compute the PMK),
2. a **4-way handshake** that gives Wireshark both nonces and the MACs - in practice it needs
   at least **message 2 plus message 1 or 3**, and it verifies the EAPOL **MIC** with the
   derived KCK before it will trust the key,
3. the **encrypted data frames** themselves.

If the handshake is missing or the MIC does not verify (wrong passphrase, wrong SSID, or a
corrupt capture), Wireshark shows the data frames with a `CCMP parameters` header but leaves the
payload encrypted. This is the single most common "why won't it decrypt" cause on the exam bench.

Keys are configured under *Edit -> Preferences -> Protocols -> IEEE 802.11 -> Decryption keys*,
or on the command line with the `uat:80211_keys` option. Wireshark accepts three key types:

| Key type | What you supply | Needs handshake? |
|----------|-----------------|------------------|
| `wpa-pwd` | `passphrase:SSID` | Yes |
| `wpa-psk` | 256-bit PMK in hex | Yes |
| `tk` | 128-bit temporal key in hex | No - decrypts directly |

### Coloring rules and field extraction

**Coloring rules** (*View -> Coloring Rules*) paint frames by display-filter match, so a class of
frame jumps out: e.g. deauth/disassoc in red, EAPOL in green, beacons dimmed. They change
nothing in the data - they are a reading aid. **Field extraction** is how you turn a dissected
frame into an answer: right-click a field -> *Apply as Column*, or scriptably with
`tshark -T fields -e <field>`. Together they turn a wall of frames into "the three deauths at
14:02 all came from this BSSID".

## Technique walkthroughs

The capture used below is `lab/wpa2-lab.pcap`, built by `lab/generate_wpa2_capture.py`. It is one
fabricated WPA2-PSK network (`PEN210-LAB`, passphrase `Highland-Marmot-2026`) with a beacon,
auth/assoc, a full 4-way handshake and two CCMP data frames.

### 1. Open a capture and write a first display filter

**What:** load the file and isolate management frames.

```bash
# GUI
wireshark lab/wpa2-lab.pcap &

# CLI: list every frame with a one-line summary
tshark -r lab/wpa2-lab.pcap
```

In the display-filter bar (or `tshark -Y`), narrow to beacons:

```bash
tshark -r lab/wpa2-lab.pcap -Y "wlan.fc.type_subtype == 0x08"
```

Expected: the single beacon for `PEN210-LAB`. Try `wlan.fc.type == 0` (all management),
`eapol` (the four handshake frames), and `wlan.fc.type_subtype == 0x20` (data frames).

### 2. Read the radiotap and 802.11 trees

**What:** inspect one frame field by field.

```bash
# Verbose dissection of the beacon, grep the interesting lines
tshark -r lab/wpa2-lab.pcap -Y "wlan.fc.type_subtype==0x08" -V \
  | grep -iE "SSID|Supported Rates|Current Channel|RSN|Pairwise|AKM"
```

The beacon's RSN information element (`wlan.rsn.*`) advertises the Group/Pairwise cipher
(CCMP, `00-0f-ac-04`) and the AKM suite (PSK, `00-0f-ac-02`) - this is how you (and Wireshark)
know the network is WPA2-PSK/CCMP before you have cracked anything.

### 3. Filter by BSSID / STA and relate a conversation

**What:** track one station's activity.

```bash
# Everything to or from our lab station
tshark -r lab/wpa2-lab.pcap -Y 'wlan.addr == 02:00:5e:aa:00:42'

# Only the frames inside our BSS
tshark -r lab/wpa2-lab.pcap -Y 'wlan.bssid == 02:00:5e:20:00:01'
```

In the GUI, right-click a frame -> *Conversation Filter -> Ethernet* (or build the filter by
hand) to relate the join: beacon -> auth -> assoc -> 4-way handshake -> data. The *Statistics ->
Conversations* window summarises who talked to whom.

### 4. Isolate the 4-way handshake

**What:** confirm a complete handshake is present (required for decryption).

```bash
tshark -r lab/wpa2-lab.pcap -Y "eapol"
```

Expected: four EAPOL frames, labelled `Message 1 of 4` ... `Message 4 of 4`. Message 1 carries
the ANonce, message 2 the SNonce and the first MIC. If you only ever see messages 1 and 2 in a
real capture, that is still enough for Wireshark - but a missing message 2 means no decryption.

### 5. Decrypt WPA2-PSK traffic with the passphrase

**What:** turn the two encrypted data frames into readable UDP.

GUI: *Edit -> Preferences -> Protocols -> IEEE 802.11* -> tick **Enable decryption** -> *Decryption
keys -> Edit -> +* -> key type `wpa-pwd`, key `Highland-Marmot-2026:PEN210-LAB` -> OK.

CLI equivalent:

```bash
tshark -r lab/wpa2-lab.pcap \
  -o "wlan.enable_decryption:TRUE" \
  -o 'uat:80211_keys:"wpa-pwd","Highland-Marmot-2026:PEN210-LAB"' \
  -Y "udp"
```

Expected: the two data frames now dissect as `radiotap:wlan_radio:wlan:llc:ip:udp:data` instead
of stopping at `...:wlan:data`. Before you add the key they stay encrypted; after, they are UDP.

### 6. Extract a field / flag from a decrypted frame

**What:** pull the payload out of the decrypted downlink frame.

```bash
# dump the decrypted bytes of the AP->STA data frame
tshark -r lab/wpa2-lab.pcap \
  -o "wlan.enable_decryption:TRUE" \
  -o 'uat:80211_keys:"wpa-pwd","Highland-Marmot-2026:PEN210-LAB"' \
  -Y "wlan.fc.fromds==1 && udp" -x
```

The ASCII column of the hex dump reveals the payload - a `FLAG{...}` string. In the GUI the same
result comes from *Follow -> UDP Stream* on the decrypted frame, or *Apply as Column* on the
payload. This is the whole point of in-tool decryption: once the TK is derived, the inner
protocols dissect exactly as if the traffic were never encrypted.

### 7. Coloring rules

**What:** make a frame class stand out.

In the GUI: *View -> Coloring Rules -> +*. Add a high-priority rule with filter
`wlan.fc.type_subtype == 0x0c` (deauth) and a red background; add `eapol` with a green background.
Rules are evaluated top-down, first match wins. Export the ruleset to reuse it across captures.

## Tools reference

| Tool | Purpose | Key flags / example |
|------|---------|---------------------|
| `wireshark` | GUI analyser | `wireshark -r cap.pcap`; decryption keys under Protocols -> IEEE 802.11 |
| `tshark` | CLI analyser | `-r` read file, `-Y` display filter, `-f` capture filter, `-V` verbose, `-x` hex, `-T fields -e <f>` extract, `-o` set a preference |
| `tshark` (decrypt) | in-tool WPA2 decryption | `-o "wlan.enable_decryption:TRUE" -o 'uat:80211_keys:"wpa-pwd","pass:SSID"'` |
| `editcap` | trim/split a capture | `editcap -A/-B <time>`, `editcap -c <n>` |
| `mergecap` | merge captures | `mergecap -w out.pcap a.pcap b.pcap` |
| `capinfos` | capture summary | `capinfos cap.pcap` |
| `dumpcap` | capture-only engine | `dumpcap -i mon0 -f "wlan type mgt"` (capture filter) |

**Pinned versions used to build and verify this lab:** Wireshark/TShark **5.0.0**, Python
**3.15**, `scapy==2.6.1`, `cryptography==43.0.1`. Decryption also works on Wireshark 3.6+ (the
`tk` key type requires 3.6 or newer).

Common display-filter cheat sheet:

```
wlan.fc.type == 0            # all management frames
wlan.fc.type_subtype == 0x08 # beacons
wlan.fc.type_subtype == 0x0c # deauthentication
wlan.ssid == "PEN210-LAB"    # frames carrying this SSID element
wlan.addr == <mac>           # frames to or from a MAC
wlan.bssid == <mac>          # frames in a BSS
eapol                        # the 4-way handshake
wlan.rsn.akms.type == 2      # PSK AKM advertised
data.data                    # frames with a data payload (post-decryption)
```

## Common pitfalls

- **Confusing the two filter languages.** `tcp port 80` is a *capture* filter; the *display*
  filter is `tcp.port == 80`. Typing one where the other is expected is a syntax error at best, a
  silently empty view at worst.
- **Expecting decryption without a handshake.** No 4-way handshake (or only message 1) means no
  key, no matter how correct the passphrase. Capture the handshake - or force one by waiting for a
  client to (re)connect.
- **Wrong SSID in the `wpa-pwd` key.** The SSID is the PBKDF2 salt. `pass:MyNet` and `pass:mynet`
  derive different PMKs; a typo looks exactly like a wrong password.
- **Not enabling decryption.** The key list can be populated but *Enable decryption* unticked -
  frames stay encrypted with no warning.
- **Assuming FCS/length tells you everything.** Radiotap may or may not include the FCS; a "short"
  frame may just be missing the trailing FCS, not truncated.
- **Mixing up address fields.** With To-DS/From-DS set, `wlan.sa` is not always `wlan.ta`. Filter
  on the field you actually mean.
- **Over-tight capture filters.** Dropping "uninteresting" frames at capture time often discards
  the beacon or handshake you later need. Capture broad, filter on display.

## Detection and mitigation

Wireshark is an **analysis** tool, not an attack - but the same techniques underpin both offence
and defence. Relevant defensive points:

- **Monitoring vs decryption.** A passive listener can always read 802.11 **management** and
  **control** frames (they are never encrypted) - SSIDs, client MACs, probe requests leaking
  previously-joined network names, and the handshake. This is unavoidable with 802.11 and is why
  management-frame contents should never be treated as confidential.
- **PSK decryption is a shared-secret problem.** Anyone with the WPA2-Personal passphrase *and* a
  captured handshake can decrypt every session on that network (each session's PTK is derivable
  from the handshake nonces + PMK). Mitigate by moving to **WPA3-SAE** (forward secrecy - a
  captured handshake plus the password does not reveal past traffic) or **WPA2/WPA3-Enterprise**
  (per-user 802.1X credentials, covered in module 11), and by rotating PSKs after staff changes.
- **Protect the handshake / detect its harvesting.** Deauthentication floods are the usual way an
  attacker forces a handshake to capture; enabling **802.11w (Protected Management Frames)** stops
  spoofed deauths, and a WIDS that alerts on bursts of `wlan.fc.type_subtype == 0x0c` from a BSSID
  flags the attempt. These deauth frames are exactly the ones a coloring rule should highlight.
- **Capture hygiene for assessors.** A `.pcap` containing a handshake plus the PSK is equivalent
  to the plaintext of the whole network - store and transmit it as sensitive evidence.

## Key takeaways

- Capture filters (BPF, `-f`, pre-disk, destructive) and display filters (Wireshark syntax, `-Y`,
  post-disk, non-destructive) are different languages for different jobs; capture broad, display
  narrow.
- `wlan.fc.type_subtype` plus the address and RSN fields are the backbone of 802.11 analysis;
  radiotap adds capture-time metadata like signal and channel.
- WPA2-PSK decryption needs passphrase + SSID + a verifiable 4-way handshake + the data frames;
  Wireshark derives the PTK/TK itself and then dissects the inner protocols normally.
- Coloring rules and field extraction (`Apply as Column`, `tshark -T fields`) turn raw frames
  into answers.

## Further reading

- IETF RFC 3610 - *Counter with CBC-MAC (CCM)* (the AEAD construction behind CCMP).
- IEEE 802.11-2020 - clause 12 (security), the 4-way handshake and CCMP definitions.
- Radiotap definition and defined fields: <https://www.radiotap.org/>.
- Wireshark User's Guide - *Filtering while capturing* and *How to Decrypt 802.11*:
  <https://www.wireshark.org/docs/wsug_html_chunked/>.
- Wireshark display-filter reference for the `wlan` and `eapol` protocols:
  <https://www.wireshark.org/docs/dfref/>.
- MITRE ATT&CK: T1040 *Network Sniffing*, T1557 *Adversary-in-the-Middle*.
