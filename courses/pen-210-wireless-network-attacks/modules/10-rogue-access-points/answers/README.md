# Answers: Rogue Access Points

Course: PEN-210 (Wireless Network Attacks) · Module 10 · Level 200 (OSWP)

Worked solutions to `lab/README.md`. Generate the survey capture first:

```bash
cd ../lab && python3 generate_rogue_ap_capture.py     # writes rogue-ap-lab.pcap (14 frames)
```

All commands below assume you run them from the `lab/` directory (or point `-r` at the pcap). Output
is deterministic, so your numbers should match these exactly.

**Rogue BSSID:** `02:aa:bb:00:13:37`  ·  **Flag:** `OSWP210{ev1l_tw1n_ch11_02aabb001337}`

---

## Exercise 1 — Census the survey

Group every beacon by advertised SSID and the BSSID that sent it:

```bash
tshark -r rogue-ap-lab.pcap -Y 'wlan.fc.type_subtype==0x08' \
  -T fields -e wlan.ssid -e wlan.bssid | sort -u
```

```
50454e3231302d434f5250    02:aa:bb:00:13:37
50454e3231302d434f5250    24:a4:3c:10:20:30
50454e3231302d4755455354  24:a4:3c:10:20:31
```

`-T fields` prints the SSID as raw hex. Decode it (or read the ASCII in the Wireshark GUI):

```bash
printf '50454e3231302d434f5250'   | xxd -r -p; echo    # PEN210-CORP
printf '50454e3231302d4755455354' | xxd -r -p; echo    # PEN210-GUEST
```

**Answer:** Two SSIDs are on air. `PEN210-GUEST` is advertised by exactly one BSSID
(`24:a4:3c:10:20:31`) — unremarkable. **`PEN210-CORP` is advertised by two different BSSIDs:**

- `24:a4:3c:10:20:30` — matches the known-good corporate AP we were given. Legitimate.
- `02:aa:bb:00:13:37` — a second radio claiming the corporate name. **Candidate rogue.**

One SSID, two BSSIDs is the trigger. The rest of the lab confirms the candidate is the impostor.

## Exercise 2 — Identify the candidate rogue by attribute comparison

Pull channel, PMF bits and signal for every beacon:

```bash
tshark -r rogue-ap-lab.pcap -Y 'wlan.fc.type_subtype==0x08' \
  -T fields -e wlan.bssid -e wlan.ds.current_channel \
  -e wlan.rsn.capabilities.mfpr -e wlan.rsn.capabilities.mfpc \
  -e radiotap.dbm_antsignal | sort -u
```

```
02:aa:bb:00:13:37  11  False  False  -66
02:aa:bb:00:13:37  11  False  False  -70
02:aa:bb:00:13:37  11  False  False  -71
02:aa:bb:00:13:37  11  False  False  -74
24:a4:3c:10:20:30   6  True   True   -45
24:a4:3c:10:20:30   6  True   True   -46
24:a4:3c:10:20:31   1  True   True   -58    # PEN210-GUEST neighbour
24:a4:3c:10:20:31   1  True   True   -59    # PEN210-GUEST neighbour
```

Side-by-side, the two `PEN210-CORP` BSSIDs:

| Attribute | Known-good `24:a4:3c:10:20:30` | Candidate `02:aa:bb:00:13:37` |
|-----------|-------------------------------|-------------------------------|
| Channel | 6 | **11** (differs) |
| PMF required (MFPR) | True | **False** (security downgrade) |
| PMF capable (MFPC) | True | **False** |
| Signal (dBm) | -45 / -46 (strong, steady) | **-66 / -70 / -71 / -74** (weaker, wandering) |

**Answer:** The candidate differs on at least three attributes — **channel (11 vs 6)**, **PMF/security
(802.11w required on the real AP, disabled on the candidate)**, and **signal (weaker and fluctuating,
i.e. transmitting from somewhere other than the known corporate AP's location)**. Each is consistent
with a separate, unauthorised radio rather than the real corporate AP.

## Exercise 3 — Inspect the OUI and the U/L bit

The U/L (universal/local) bit is `0x02` in the **first octet** of the MAC. Set → the address is
**locally administered** (not a vendor-burned global address). Test the first octet of each BSSID:

```bash
python3 -c "print('%s' % ('locally administered' if 0x24 & 0x02 else 'global'))"   # 24:a4:3c... -> global
python3 -c "print('%s' % ('locally administered' if 0x02 & 0x02 else 'global'))"   # 02:aa:bb... -> locally administered
```

```
global
locally administered
```

In the Wireshark GUI, expand a beacon → *IEEE 802.11* → the BSSID address: it shows
`.... ..1. = LG bit: Locally administered (1)` for `02:aa:bb:00:13:37`, and the real AP's
`24:a4:3c` resolves to a vendor OUI while the rogue's `02:aa:bb` does not.

**Answer:** `24:a4:3c:10:20:30` is **globally administered** — `0x24 & 0x02 == 0` — a real vendor OUI,
as a corporate AP should have. `02:aa:bb:00:13:37` is **locally administered** — `0x02 & 0x02 != 0`.
Corporate APs ship with globally-unique vendor MACs; a locally-administered BSSID advertising the
corporate SSID is the fingerprint of a **software AP / spoofed or randomised MAC**, i.e. an impostor.
The single bit tested is `0x02` of the first octet.

## Exercise 4 — Catch the client being lured

```bash
tshark -r rogue-ap-lab.pcap -Y 'wlan.fc.type_subtype==0x04 || wlan.fc.type_subtype==0x05' \
  -T fields -e frame.number -e wlan.fc.type_subtype -e wlan.sa -e wlan.da -e wlan.ssid
```

```
9   0x04  02:00:5e:c1:1e:07  ff:ff:ff:ff:ff:ff  50454e3231302d434f5250   # client probes for PEN210-CORP
10  0x05  24:a4:3c:10:20:30  02:00:5e:c1:1e:07  50454e3231302d434f5250   # real AP answers
11  0x05  02:aa:bb:00:13:37  02:00:5e:c1:1e:07  50454e3231302d434f5250   # ROGUE answers too
```

**Answer:** In frame 9 the client (`02:00:5e:c1:1e:07`) sends a **directed probe request** for
`PEN210-CORP`. It receives **two probe responses**: frame 10 from the real AP (`24:a4:3c:10:20:30`) and
frame 11 from the rogue (`02:aa:bb:00:13:37`). This is the moment of risk: the client asked for one
saved network and got two "it's me" answers, so its auto-join logic — typically favouring the stronger
signal or the first/responsive AP — may associate it with the **rogue**, handing the attacker its next
4-way handshake and a man-in-the-middle position. A known SSID answered by an unauthorised BSSID is the
twin caught in the act.

## Exercise 5 — Confirm the rogue and recover the flag

The rogue beacon carries a vendor-specific element (tag 221) that the legitimate APs do not. Find who
emits it:

```bash
tshark -r rogue-ap-lab.pcap -Y 'wlan.tag.number==221' -T fields -e frame.number -e wlan.bssid | sort -u
```

```
13  02:aa:bb:00:13:37
3   02:aa:bb:00:13:37
5   02:aa:bb:00:13:37
8   02:aa:bb:00:13:37
```

Only `02:aa:bb:00:13:37` carries the vendor element — the rogue is confirmed. Read the flag planted in
it (the string is contiguous on disk, so `strings` is simplest):

```bash
strings rogue-ap-lab.pcap | grep -o 'OSWP210{[^}]*}' | sort -u
# OSWP210{ev1l_tw1n_ch11_02aabb001337}
```

**Answer:** Rogue BSSID **`02:aa:bb:00:13:37`**, confirmed by the vendor-specific element it alone
broadcasts (and corroborated by every anomaly from Exercises 2-3).
**Flag:** `OSWP210{ev1l_tw1n_ch11_02aabb001337}`.

## Exercise 6 — Write a detection heuristic

**(a) Plain-English WIDS policy.** *Maintain an allow-list of authorised BSSIDs for each corporate
SSID. For every beacon or probe response advertising a monitored SSID (`PEN210-CORP`), alert if the
source BSSID is not on the allow-list. Escalate to high severity when the offending BSSID is
**locally administered** (first-octet `0x02` bit set), is on an **unexpected channel**, or advertises
a **weaker security posture** (PMF not required / weaker cipher) than the authorised AP.*

**(b) Concrete tshark filter** — known SSID, unknown BSSID:

```bash
tshark -r rogue-ap-lab.pcap \
  -Y 'wlan.fc.type_subtype==0x08 && wlan.ssid contains "PEN210-CORP" && wlan.bssid != 24:a4:3c:10:20:30' \
  -T fields -e frame.number -e wlan.bssid -e wlan.ds.current_channel
```

```
3   02:aa:bb:00:13:37  11
5   02:aa:bb:00:13:37  11
8   02:aa:bb:00:13:37  11
13  02:aa:bb:00:13:37  11
```

The filter returns **only** the rogue's beacons and never fires on the legitimate `PEN210-CORP`
(allow-listed BSSID) or on `PEN210-GUEST` (different SSID). A stricter, corroborating variant that also
demands the security downgrade:

```bash
tshark -r rogue-ap-lab.pcap \
  -Y 'wlan.fc.type_subtype==0x08 && wlan.ssid contains "PEN210-CORP" && wlan.rsn.capabilities.mfpr==0' \
  -T fields -e frame.number -e wlan.bssid
```

(If your tshark build rejects the string match, substitute the raw hex SSID:
`wlan.ssid == 50:45:4e:32:31:30:2d:43:4f:52:50`.)

**Success check:** both filters return exactly frames 3, 5, 8, 13 — the four rogue beacons — and
nothing else.

## Exercise 7 — (OPTIONAL, hardware-dependent) Live passive survey

Only against access points **you own**. Reference walkthrough:

```bash
sudo airmon-ng start wlan0            # -> wlan0mon (monitor mode)
sudo airodump-ng wlan0mon             # passive, channel-hopping survey
# read the table: BSSID | PWR | CH | ENC | ESSID  -- one row per radio
sudo airmon-ng stop wlan0mon          # restore managed mode
```

**Expected:** if you have deliberately brought up two of your own APs on the same SSID, `airodump-ng`
shows two BSSID rows with the same ESSID — the live form of the census from Exercise 1 — each with its
real vendor OUI, its channel and its `PWR`. Kismet (Module 14) performs this continuously and raises
its own duplicate-SSID / new-device alerts. If you have no hardware, `rogue-ap-lab.pcap` is the exact
offline substitute and you have already done the detective work in Exercises 1-6.

---

## Self-check quiz

1. What is the difference between a *rogue AP* and an *evil twin*?
2. Why is an SSID (network name) not a trustworthy identifier of a network?
3. In the survey, what single observation first flags `PEN210-CORP` as suspect, and why is that
   observation a *trigger* rather than *proof* of a rogue?
4. What is the U/L bit, which value of the first MAC octet sets it, and why does a locally-administered
   BSSID advertising a corporate SSID matter?
5. List three beacon attributes (besides the BSSID itself) on which the lab's rogue differs from the
   legitimate corporate AP.
6. Why does a client probing for a saved network and receiving two probe responses constitute a risk?
7. Does a successful WPA2-PSK connection prove the client joined the *real* AP? What actually
   authenticates the network to the client?
8. Write, in words, a detection rule that distinguishes the rogue from the legitimate `PEN210-CORP`
   without flagging the legitimate `PEN210-GUEST`.
9. A sophisticated twin spoofs the *exact* BSSID of the real AP. BSSID matching no longer separates
   them — name two other signals a WIDS can use.
10. Give the single most effective *mitigation* against evil twins and explain why it works.

### Quiz answers

1. A **rogue AP** is any unauthorised access point operating on or near a network (including an
   employee's unsanctioned router). An **evil twin** is a specific malicious rogue that copies a
   *legitimate network's SSID* to lure clients into associating with it.
2. Because nothing binds an SSID to an operator — any radio can transmit any name. Beacons are
   unauthenticated, so a client cannot cryptographically verify that a beacon claiming `PEN210-CORP`
   came from the real AP. The name is a label, not an identity.
3. The observation is **one SSID (`PEN210-CORP`) advertised by two different BSSIDs**
   (`24:a4:3c:10:20:30` and `02:aa:bb:00:13:37`). It is only a trigger because a legitimate SSID can
   run on many APs; the verdict requires checking the BSSID against an authorised allow-list and
   comparing attributes.
4. The **U/L (universal/local) bit** is `0x02` in the first octet of a MAC; when set, the address is
   **locally administered** rather than a globally-unique vendor address. In the lab, `0x02 & 0x02`
   is set for the rogue and clear for `0x24`. A locally-administered BSSID advertising a corporate SSID
   is a classic sign of a software AP, spoofed or randomised MAC — i.e. not real corporate hardware.
5. Any three of: **channel** (11 vs 6), **PMF/802.11w** (required on the real AP, disabled on the
   rogue), **signal strength** (strong+steady vs weaker+wandering), and the presence of an unexpected
   **vendor-specific element**.
6. Because the client's auto-join logic will associate with one of the answering APs — typically the
   stronger-signalled or first to respond — with no user interaction. If it picks the rogue, its 4-way
   handshake and subsequent traffic go to the attacker (MITM / handshake capture).
7. **No.** WPA2-PSK proves both sides share the *passphrase*, not that the AP is the authorised one; a
   twin that knows the PSK completes the handshake and the user notices nothing. Only **802.1X with
   server-certificate validation** (WPA-Enterprise) authenticates the *network* to the client, so a
   twin lacking the server's private key is rejected.
8. "For any beacon/probe response advertising `PEN210-CORP`, alert if the source BSSID is not the
   authorised `24:a4:3c:10:20:30`." Because `PEN210-GUEST` is a different SSID it is never evaluated,
   and the one authorised corporate BSSID never fires — only the rogue does. (Escalate on a
   locally-administered BSSID, wrong channel, or PMF-off downgrade.)
9. Any two of: **channel** mismatch (same SSID/BSSID appearing on an unexpected channel),
   **signal-strength / location** inconsistency (the real AP cannot be in two places), **802.11
   sequence-number** discontinuities, and **beacon-timing/timestamp** anomalies — all exposing a second
   physical radio behind the cloned identity.
10. **WPA-Enterprise (802.1X) with client-side server-certificate validation.** The client validates
    the RADIUS server's certificate (and server name) before releasing credentials, so an evil twin
    without the legitimate private key is rejected *by the client itself* — defeating the lure even
    when the attacker knows the network name. (Requiring **PMF/WPA3** is the strongest complementary
    hardening, and a maintained authorised-BSSID allow-list is what makes detection reliable.)
