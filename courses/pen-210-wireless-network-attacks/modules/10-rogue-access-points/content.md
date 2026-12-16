# Rogue Access Points

Course: PEN-210 (Wireless Network Attacks) · Module 10 · Level 200 (OSWP)

> Official description: *Understand the risks posed by rogue access points, learn how to detect them,
> and implement mitigation measures.*

Modules 01-09 taught you to read the air. You can classify any 802.11 frame (06), recognise a WPA2
4-way handshake and the deauthentication frames that force one (06-07), crack a captured PSK or PMKID
offline (07-08), and attack WPS (09). This module turns a corner: it is about an attacker who does not
crack *your* network at all, but stands up a **second** network that pretends to be it — and about how
a defender spots that second network from a passive survey.

A **rogue access point** is any AP operating on or near a network without authorisation. The most
dangerous variety is the **evil twin**: an AP that copies a legitimate network's SSID so that clients
— and people — cannot tell them apart. Once a victim's device associates with the twin instead of the
real AP, the attacker is positioned for everything that follows in this course: a man-in-the-middle
position (bettercap, Module 13), a captive-portal credential prompt (Module 12), or simply harvesting
the 4-way handshake the victim hands over on connect.

This module is deliberately **defence-weighted**. You will understand *how* an evil twin mimics a
legitimate SSID and *why* clients fall for it, but the hands-on work is **detection**: given a passive
survey capture containing a legitimate AP and a rogue twin, find the rogue and name the anomalies that
expose it. The core lab is **100% offline** — you generate the survey yourself with a pinned script
describing APs you own, so no radio and no third party is involved. A clearly marked optional section
shows the live equivalent, and even that is a *passive survey of your own lab*, never an attack on
anyone's clients. We do **not** build a working credential-harvesting portal here; that crosses the
line from learning detection into operating a trap, and the detection skills are what the module is
about.

## Learning objectives

By the end of this module you should be able to:

1. **Define** rogue AP, evil twin, and karma/beacon-based variants, and explain the risk each poses to
   a client and to an organisation.
2. **Explain why an evil twin works**: SSID is not an identity, clients rank networks by name and
   signal, and classic management/beacon frames are unauthenticated.
3. **Build a survey census** from a capture and group advertised SSIDs by BSSID to surface the tell-
   tale sign of a twin — **one SSID advertised by two or more BSSIDs**.
4. **Measure the anomalies** that distinguish a rogue from the legitimate AP: a different/locally-
   administered BSSID (OUI), a different channel, an out-of-place signal, and a security downgrade
   (e.g. PMF or encryption turned off).
5. **Write a detection heuristic** — a concrete rule a WIDS or an analyst could apply — that fires on
   the rogue and not on legitimate neighbours.
6. **Recommend mitigations**: a managed WIDS/WIPS, 802.11w PMF and WPA3, an allow-list of authorised
   BSSIDs, 802.1X/certificate-validated client config, and user guidance.

## Background

### What counts as a rogue AP

"Rogue" is about **authorisation**, not malice. Three common shapes:

- **Unauthorised employee AP.** Someone plugs a consumer router into the corporate LAN for
  convenience. It may have a weak or open config and bridges the wired network to the air. No attacker
  needed — it is a rogue because nobody approved it, and it is a real breach of the network edge.
- **Evil twin.** An attacker runs a software AP (e.g. `hostapd` / `airbase-ng`) that advertises a
  **legitimate network's SSID**. The goal is to get victims' devices to associate with the twin
  instead of the real AP. This is the focus of the module.
- **Karma / probe-response AP.** A variant that listens for the directed **probe requests** devices
  emit for networks they have joined before, then answers "yes, that's me" for *whatever* SSID is
  asked. A phone looking for `HomeWiFi` gets an AP claiming to be `HomeWiFi`. Modern OSes mitigate
  this by randomising MACs and preferring passive scanning, but legacy and misconfigured devices
  remain vulnerable.

### Why SSID is not an identity

A beacon advertises an SSID — a human-readable name — and a BSSID (the AP radio's MAC address). The
crucial fact an attacker exploits: **nothing binds an SSID to a specific operator.** Any radio can
transmit any SSID it likes. When a client sees two networks named `PEN210-CORP`, it does not ask "which
one is the real company AP?" It applies a far cruder rule: *among networks with a matching saved
profile, prefer the one with the strongest signal (and, historically, an open or already-trusted
security config).* An attacker who puts a stronger-signalled twin near the victim, or who positions it
where the real AP is weak, can win that contest.

Three design facts make this possible, all of which you have met earlier in the course:

- **Beacons and probe responses are broadcast in the clear and are unauthenticated.** A client cannot
  cryptographically verify that a beacon claiming to be `PEN210-CORP` came from the real AP (06).
- **WPA2-PSK proves the client and AP share a passphrase, not that the AP is the right one.** On an
  evil twin running the *same* PSK (e.g. a leaked office password), the handshake succeeds and the
  victim notices nothing. Only **802.1X with server-certificate validation** (WPA-Enterprise, Module
  11) actually authenticates the *network* to the client.
- **Auto-join is the default.** Devices reconnect silently to any SSID in their saved list, so a
  convincing twin needs no user interaction at all.

### The evil-twin lifecycle, from the defender's seat

```
   attacker                         victim device                 real AP (PEN210-CORP)
      |                                   |                               |
      | stand up twin: same SSID,         |                               |
      | own BSSID, own channel  --------> |   (two networks now named      |
      |                                   |    PEN210-CORP are on air)     |
      |                                   | auto-join picks strongest /    |
      |                                   | best-matching profile          |
      | <==== victim associates with twin |                               |
      | now MITM / portal / handshake     |                               |
```

From a **survey** — a passive capture of beacons and probe frames across channels — the defender never
sees the attacker's intent. What they *can* see is the physical-layer and protocol residue the twin
cannot hide: it is a *second* radio, with its *own* MAC, on its *own* channel, at its *own* distance,
often with a subtly *different* advertised config. Detection is the craft of noticing those
differences against a known-good baseline.

### What a twin cannot fake (easily), and what it can

| Attribute | Can the twin match the real AP? | Detection value |
|-----------|---------------------------------|-----------------|
| SSID (network name) | Yes — trivially | None on its own; the lure |
| BSSID (radio MAC) | It *can* spoof the exact BSSID, but usually runs its own | **High** — a new/unexpected BSSID for a known SSID |
| OUI (vendor bits of the MAC) | Often no — software APs use random/locally-administered MACs | **High** — U/L bit set, or wrong vendor |
| Channel | Yes, but frequently differs (and you hear it while it mimics) | Medium — same SSID on an unexpected channel |
| Signal / location | No — it transmits from where the attacker is | Medium — a known SSID from an impossible signal/direction |
| Security (RSN: cipher, PMF) | It can match, but often downgrades to lure or to capture | **High** — same SSID advertising weaker security |
| Beacon timing / sequence numbers | Rarely matches the real hardware | Medium — a WIDS signal |

The strongest *single* detector, and the one the lab is built on, is the first: **one SSID, two
BSSIDs.** A legitimate SSID can legitimately appear on several BSSIDs (a multi-AP campus deployment),
so the defender's job is not "two BSSIDs = rogue" but "is this BSSID on my **authorised** list, and do
its attributes match a real AP?" That is why a maintained allow-list of authorised BSSIDs is the
backbone of rogue detection.

## Technique walkthroughs

All commands below run against the **offline** survey capture you build in `lab/`
(`rogue-ap-lab.pcap`). They need only `tshark`; nothing touches a radio. The capture is a passive
survey of a fabricated air space: the legitimate corporate AP `PEN210-CORP`, a legitimate neighbour
`PEN210-GUEST`, and a rogue evil twin of `PEN210-CORP`. Read these as the methodology, not as answers
to copy.

### 1. Census the survey: who is beaconing?

Group every beacon by the SSID it advertises and the BSSID that sent it. (`-T fields` prints the SSID
as hex; decode it with `xxd -r -p`, or just read the ASCII column in the Wireshark GUI.)

```bash
tshark -r rogue-ap-lab.pcap -Y 'wlan.fc.type_subtype==0x08' \
  -T fields -e wlan.ssid -e wlan.bssid | sort -u
```

Decode the hex SSIDs and you get a table like:

```
PEN210-CORP    24:a4:3c:10:20:30     <- the known-good corporate AP
PEN210-CORP    02:aa:bb:00:13:37     <- a SECOND BSSID claiming the same name  (!)
PEN210-GUEST   24:a4:3c:10:20:31     <- a different SSID, one BSSID  (fine)
```

`PEN210-GUEST` is unremarkable: one name, one radio. `PEN210-CORP` is advertised by **two** different
BSSIDs. One of them is your known-good AP (`24:a4:3c:10:20:30`); the other is a candidate rogue. The
rest of the walkthrough is about confirming which, and why.

### 2. Compare the two BSSIDs attribute by attribute

Pull the key beacon attributes for every beacon, then line up the two `PEN210-CORP` BSSIDs:

```bash
tshark -r rogue-ap-lab.pcap -Y 'wlan.fc.type_subtype==0x08' \
  -T fields -e wlan.bssid -e wlan.ds.current_channel \
  -e wlan.rsn.capabilities.mfpr -e wlan.rsn.capabilities.mfpc \
  -e radiotap.dbm_antsignal | sort -u
```

Collapsed to one line per BSSID, the two `PEN210-CORP` radios compare like this:

```
BSSID               ch   mfpr   mfpc   signal(dBm)
24:a4:3c:10:20:30    6   True   True   -45 / -46        # known-good: ch6, PMF required, strong+steady
02:aa:bb:00:13:37   11   False  False  -66 / -70 / -71 / -74  # candidate: ch11, PMF OFF, weaker+wandering
```

Four anomalies separate the candidate from the known-good AP:

1. **Different BSSID** for the same SSID — the trigger.
2. **Different channel** (11 vs the corporate 6).
3. **Security downgrade** — PMF (802.11w) is *required* on the real AP and *off* on the candidate.
4. **Out-of-place signal** — weaker and varying, i.e. transmitting from somewhere other than the known
   corporate AP location.

### 3. Inspect the OUI: is the BSSID even real hardware?

A MAC's first octet carries two special bits. The **U/L (universal/local) bit** is `0x02`: if it is
set, the address is **locally administered** — not a globally-unique address burned into a vendor's
NIC. Software APs, MAC randomisation and spoofing frequently produce locally-administered MACs. Check
the first octet of each BSSID:

```bash
# first octet of the candidate rogue BSSID is 0x02
python3 -c "print('locally administered' if 0x02 & 0x02 else 'global')"   # -> locally administered
python3 -c "print('locally administered' if 0x24 & 0x02 else 'global')"   # 0x24 (real AP) -> global
```

The real corporate AP's BSSID begins `24:a4:3c` — a globally-administered OUI (the `0x02` bit in `0x24`
is clear). The candidate begins `02:...` — the `0x02` bit is set, so it is a **locally-administered**
address. A corporate AP's radio MAC should be a real vendor OUI; a locally-administered BSSID
advertising a corporate SSID is a loud signal. (In the Wireshark GUI, the packet-detail line for the
BSSID shows `LG bit: Locally administered` and the resolved vendor — or "unknown" for a made-up OUI.)

### 4. Watch the client get lured (the risk, made concrete)

The survey also caught the lab client actively probing for `PEN210-CORP`, and **both** APs answering:

```bash
tshark -r rogue-ap-lab.pcap -Y 'wlan.fc.type_subtype==0x04 || wlan.fc.type_subtype==0x05' \
  -T fields -e frame.number -e wlan.fc.type_subtype -e wlan.sa -e wlan.da -e wlan.ssid
```

```
9   0x04  02:00:5e:c1:1e:07  ff:ff:ff:ff:ff:ff  PEN210-CORP   # client: "is PEN210-CORP here?"
10  0x05  24:a4:3c:10:20:30  02:00:5e:c1:1e:07  PEN210-CORP   # real AP: "yes"
11  0x05  02:aa:bb:00:13:37  02:00:5e:c1:1e:07  PEN210-CORP   # ROGUE:   "yes, me too"
```

This is the dangerous moment: the client sent one directed probe for a saved network and received two
"yes" answers. Whichever it associates with — often the stronger or first-answering — decides whether
its next 4-way handshake goes to the real AP or the attacker. A defender seeing a known SSID answered
by an unauthorised BSSID has caught the twin in the act.

### 5. Confirm the rogue and recover the lab flag

The lab's rogue beacon carries a vendor-specific element (tag 221) as a marker you can retrieve only
once you have isolated the right BSSID. Find which BSSID emits a vendor tag, then read the flag:

```bash
tshark -r rogue-ap-lab.pcap -Y 'wlan.tag.number==221' -T fields -e frame.number -e wlan.bssid
# every hit is BSSID 02:aa:bb:00:13:37 -> confirms the rogue

strings rogue-ap-lab.pcap | grep OSWP210        # OSWP210{...} marker planted in the rogue beacon
```

Reading the flag means you identified the rogue BSSID, not merely that two networks share a name.

### 6. Write the detection heuristic

Turn your findings into a rule. In words: *for each advertised SSID on our authorised list, every
BSSID advertising it MUST be on the authorised-BSSID allow-list; alert on any BSSID that is not — and
treat a locally-administered BSSID, a wrong channel, or a weaker RSN (PMF off / encryption downgraded)
for a known SSID as high-severity.* As a Wireshark/tshark approximation that flags beacons for
`PEN210-CORP` whose BSSID is **not** the one known-good radio:

```bash
tshark -r rogue-ap-lab.pcap \
  -Y 'wlan.fc.type_subtype==0x08 && wlan.ssid contains "PEN210-CORP" && wlan.bssid != 24:a4:3c:10:20:30' \
  -T fields -e frame.number -e wlan.bssid -e wlan.ds.current_channel
# if your build rejects the string match, match the raw hex SSID instead:
#   wlan.ssid == 50:45:4e:32:31:30:2d:43:4f:52:50
```

Every frame it returns is the rogue. That is the shape of a real WIDS rule: known SSID, unknown BSSID.

### 7. (Hardware-dependent, OPTIONAL) The live passive survey of your OWN lab

> **This section requires hardware and is not needed for the lab's success conditions. It is a
> PASSIVE survey of access points you own, not an attack.** Only survey networks you operate.
> Standing up an evil twin of an SSID you do not own, or that real third-party clients might join, is
> illegal in most jurisdictions — do not do it. The offline capture already contains every anomaly you
> need to practise detection.

With a monitor-mode adapter you can survey your own lab's air and see real beacons from your own APs:

```bash
sudo airmon-ng start wlan0                 # aircrack-ng 1.7: adapter -> monitor mode (wlan0mon)
sudo airodump-ng wlan0mon                  # channel-hops; lists BSSID / PWR / CH / ENC / ESSID
```

`airodump-ng`'s table is the live version of your census: one row per BSSID, with its channel, signal
(`PWR`), encryption and ESSID. If you have intentionally configured **two of your own APs** with the
same SSID (a legitimate way to study the detection), you will see the same "one SSID, two BSSIDs"
pattern — with their real vendor OUIs. A dedicated surveyor such as **Kismet** (Module 14) does this
continuously and will raise its own rogue/duplicate-SSID alerts.

```bash
sudo airmon-ng stop wlan0mon               # teardown: restore managed mode
```

If you have no hardware you have already done the analytically important part offline.

## Tools reference

Pin these versions for reproducibility.

| Tool | Version | Role in this module | One-line example |
|------|---------|---------------------|------------------|
| Python | 3.11+ | runs the survey generator | `python3 generate_rogue_ap_capture.py` |
| scapy | `2.6.1` | builds the synthetic survey `.pcap` offline | `pip install scapy==2.6.1` |
| Wireshark | `4.4.x`+ | GUI beacon/RSN dissection, OUI lookup | open `rogue-ap-lab.pcap`, filter `wlan.fc.type_subtype==0x08` |
| tshark | `4.4.x`+ | CLI survey census / scripting | `tshark -r rogue-ap-lab.pcap -Y wlan.fc.type_subtype==0x08` |
| aircrack-ng suite | `1.7` | *optional* live passive survey of your own APs | `airodump-ng wlan0mon` |
| Kismet | `2023-07`+ | *optional* continuous surveyor / rogue alerts (Module 14) | `kismet -c wlan0mon` |

Display filters you will reuse:

| Filter | Shows |
|--------|-------|
| `wlan.fc.type_subtype==0x08` | beacons |
| `wlan.fc.type_subtype==0x05` | probe responses |
| `wlan.fc.type_subtype==0x04` | probe requests |
| `wlan.ssid` | advertised SSID (prints as hex with `-T fields`; `contains "name"` matches text) |
| `wlan.bssid` | the advertising radio's MAC |
| `wlan.ds.current_channel` | advertised channel |
| `wlan.rsn.capabilities.mfpr` / `.mfpc` | PMF required / capable bits |
| `radiotap.dbm_antsignal` | received signal strength (dBm) |
| `wlan.tag.number==221` | vendor-specific elements |

## Common pitfalls

- **Treating "two BSSIDs, one SSID" as proof of a rogue.** It is a *trigger*, not a verdict. Legitimate
  campuses run one SSID on dozens of APs. The verdict comes from checking the BSSID against an
  authorised allow-list and comparing attributes — which is why maintaining that allow-list matters.
- **Trusting the SSID.** The whole attack is that the name is free to copy. Never identify a network by
  name alone; identify the *radio* (BSSID) and verify its attributes.
- **Trusting the BSSID either, when the attacker spoofs it exactly.** A twin *can* clone the real
  BSSID. Then BSSID equality no longer separates them, and you fall back to channel, signal/direction,
  sequence-number and timing anomalies, and the fact that two radios now claim one MAC (a WIDS sees the
  impossible signal/sequence behaviour). The lab's rogue uses its own BSSID; know that the harder case
  exists.
- **Forgetting the OUI/U-L bit tell.** A locally-administered BSSID (`0x02` bit set in the first octet)
  for a corporate SSID is a strong, cheap signal that people overlook.
- **Surveying on one channel.** A twin frequently sits on a *different* channel from the real AP. A
  single-channel capture can miss it entirely; a real survey channel-hops (airodump-ng/Kismet do this
  automatically). The offline lab sidesteps this by handing you all channels in one file.
- **Confusing WPA2-PSK success with network authenticity.** If the twin knows the PSK, the client
  connects cleanly and nothing looks wrong to the user. Only 802.1X with certificate validation
  authenticates the network itself — a key reason the next module (WPA-Enterprise) matters.

## Detection and mitigation

Rogue and evil-twin APs exist because an SSID is a name anyone can broadcast and classic beacons are
unauthenticated. You cannot stop a radio from lying about its name, so defence is a combination of
**detecting** the lie and **hardening** clients so the lie does not pay off.

### Detection

- **Authorised-BSSID allow-list (the backbone).** Maintain the set of BSSIDs your APs legitimately use.
  Then the rule is simple and the lab proves it: *any BSSID advertising a corporate SSID that is not on
  the allow-list is a rogue until proven otherwise.* Everything else below is signal that raises or
  confirms severity.
- **Duplicate-SSID / BSSID-anomaly monitoring.** Alert when a monitored SSID appears from an unexpected
  BSSID, a **locally-administered** BSSID (U/L bit set), or an unexpected vendor OUI.
- **Channel and RF/location anomalies.** A known SSID appearing on an unexpected channel, or from a
  signal strength/direction inconsistent with the known AP's placement, flags a second physical radio.
  Multiple sensors enable rough triangulation.
- **Security-downgrade detection.** A beacon for a known SSID that advertises weaker security than your
  standard — **PMF off** where you require it, a weaker cipher, or **open** where you run WPA2/WPA3 — is
  both a lure and a tell. The lab rogue advertises PMF-off CCMP against a PMF-required corporate AP.
- **Sequence-number and timing analysis.** A WIDS compares the 802.11 sequence-number progression and
  beacon timing of frames claiming a given BSSID; a second radio spoofing the same BSSID cannot keep
  the real AP's smooth sequence, exposing even an exact-BSSID clone.
- **Managed WIDS/WIPS and Kismet.** Enterprise controllers (Cisco, Aruba, Meraki, Ruckus) run rogue
  classification continuously, and some WIPS can **contain** a rogue (targeted deauth of clients from
  the rogue — use lawfully, on your own estate only). Kismet (Module 14) is the open-source surveyor
  that raises duplicate-SSID and new-AP alerts.

### Mitigation and hardening

- **802.11w PMF, and WPA3.** PMF protects robust management frames so a twin cannot deauth clients off
  the real AP to herd them onto itself; WPA3 makes PMF mandatory and adds SAE, raising the bar
  further. Require PMF on your own APs — the lab shows the rogue could not even match that setting.
- **WPA-Enterprise (802.1X) with server-certificate validation.** This is the real fix for evil twins:
  the client validates the RADIUS server's **certificate** before sending credentials, so a twin
  without the private key is rejected *by the client*. Configure clients to validate the cert and the
  server name, and do not let users click past certificate warnings. (Module 11 attacks exactly the
  misconfiguration where they can.)
- **Client configuration and user guidance.** Disable auto-join for sensitive SSIDs, remove stale saved
  networks (karma bait), prefer passive scanning, and use modern OS MAC randomisation. Teach users that
  a familiar network name is not proof of a safe network, and that an unexpected certificate or
  captive-portal prompt is a stop sign.
- **Wired-side rogue control.** For the plugged-in-router class of rogue, use **802.1X / NAC** on switch
  ports and MAC/port security so an unauthorised AP cannot bridge onto the LAN in the first place.
- **Baseline and drill.** Keep an up-to-date map of authorised SSIDs, BSSIDs, channels and locations;
  without that baseline every detection rule above is guesswork.

MITRE ATT&CK mappings: standing up an evil twin to intercept traffic is **Adversary-in-the-Middle
(T1557)**; the rogue AP itself is an instance of **Rogue Wi-Fi Access Points** under hardware/network
access (**T1200** in the enterprise sense of unauthorised network hardware); luring saved-network
auto-join relates to **Spoof** techniques against wireless clients.

## Key takeaways

- A **rogue AP** is any unauthorised AP; an **evil twin** is a rogue that copies a legitimate SSID to
  lure clients. The risk is MITM, credential capture, or handshake harvesting — no cracking required.
- **SSID is a name, not an identity.** Any radio can broadcast any name; beacons are unauthenticated;
  WPA2-PSK proves a shared passphrase, not that the AP is the right one.
- The master detection trigger is **one SSID advertised by an unauthorised BSSID.** Confirm with
  attribute anomalies: locally-administered/wrong-OUI BSSID, unexpected channel, out-of-place signal,
  and a security downgrade (PMF off / weaker cipher).
- A twin that spoofs the exact BSSID defeats BSSID matching; fall back to channel, signal/location,
  and **sequence-number/timing** analysis — the job of a WIDS.
- Detection rests on a maintained **authorised-BSSID allow-list**; hardening rests on **PMF/WPA3** and,
  decisively, **802.1X with server-certificate validation**, which authenticates the network to the
  client so a twin is rejected.

## Further reading

- IEEE Std 802.11-2020 — beacon and probe frame formats (§9), the RSN information element and Protected
  Management Frames (§12). <https://standards.ieee.org/standard/802_11-2020.html>
- IEEE Std 802.11w-2009 — Protected Management Frames amendment (now part of 802.11-2020).
- Wi-Fi Alliance, *WPA3 Specification* — PMF mandatory, SAE. <https://www.wi-fi.org/discover-wi-fi/security>
- IEEE 802.1X-2020 — port-based network access control (the basis of WPA-Enterprise and wired NAC).
- Wireshark Wiki, *IEEE 802.11* capture and dissection notes. <https://wiki.wireshark.org/Wi-Fi>
- Kismet documentation — wireless surveying and alerting. <https://www.kismetwireless.net/docs/>
- IEEE Registration Authority — OUI / MAC address block lookup (U/L and I/G bits).
  <https://standards-oui.ieee.org/>
- MITRE ATT&CK: Adversary-in-the-Middle (T1557), Hardware Additions (T1200).
  <https://attack.mitre.org/techniques/T1557/>
