# Answers: Wireshark Essentials

Course: PEN-210 (OSWP), Module 05

Worked solutions for `../lab/README.md`. Commands are shown with `tshark` (GUI equivalents noted);
all were verified against the included `wpa2-lab.pcap` with Wireshark/TShark 5.0.0. Run them from
the module `lab/` directory, or adjust the path to the capture.

The one thing you need throughout for decryption:

```
key type : wpa-pwd
key      : Highland-Marmot-2026:PEN210-LAB
```

---

## Exercise 1 - Inventory the capture

```bash
tshark -r wpa2-lab.pcap
```

Output (abridged):

```
 1  Beacon frame, SN=100, SSID="PEN210-LAB"
 2  Authentication, SN=10
 3  Authentication, SN=101
 4  Association Request, SSID="PEN210-LAB"
 5  Association Response
 6  EAPOL  Key (Message 1 of 4)
 7  EAPOL  Key (Message 2 of 4)
 8  EAPOL  Key (Message 3 of 4)
 9  EAPOL  Key (Message 4 of 4)
10  802.11 Data, SN=14   (.p......  Protected)
11  802.11 Data, SN=105  (.p......  Protected)
```

**11 frames**: 1 beacon, 2 authentication, 1 association request + 1 response, 4 EAPOL handshake
frames, 2 protected data frames. The beacon's `wlan.fc.type_subtype` is **`0x08`**.

```bash
# confirm the beacon's subtype programmatically
tshark -r wpa2-lab.pcap -Y "frame.number==1" -T fields -e wlan.fc.type_subtype   # -> 0x0008
```

---

## Exercise 2 - Management-frame triage

(a) All management frames - `type == 0`:

```bash
tshark -r wpa2-lab.pcap -Y "wlan.fc.type == 0"
```

Returns the beacon, both authentication frames, and the association request/response (5 frames;
the EAPOL and data frames are type 2 = data, so they are excluded).

(b) Just the beacon:

```bash
tshark -r wpa2-lab.pcap -Y "wlan.fc.type_subtype == 0x08"
```

Read the beacon's advertised parameters:

```bash
tshark -r wpa2-lab.pcap -Y "wlan.fc.type_subtype==0x08" -V \
  | grep -iE "SSID:|Current Channel|Pairwise Cipher Suite type|Auth Key Management .*type"
```

Answers:

- **SSID:** `PEN210-LAB`
- **Channel:** `6` (from the DS Parameter Set element)
- **Pairwise cipher:** **CCMP (AES)** - suite selector `00-0f-ac-04`
- **AKM suite:** **PSK** - suite selector `00-0f-ac-02`

Reasoning: before touching any key you can already classify this as WPA2-Personal/CCMP from the
RSN IE alone. That tells you decryption will require a PSK and a handshake (not, say, a WEP key).

---

## Exercise 3 - Radiotap vs 802.11

```bash
tshark -r wpa2-lab.pcap -Y "frame.number==1" -V | sed -n '/Radiotap Header/,/802.11/p'
```

**Fields contributed by radiotap** (metadata the capture tool adds, *not* transmitted over the
air): examples are the **Present flags bitmap**, and any of **Channel/frequency**, **data Rate**,
**dBm Antenna Signal**, **FCS status** - whichever the capturing driver filled in. (This synthetic
capture uses a minimal radiotap header, so the teaching point is *which* fields are radiotap's to
give, not their values; a real monitor-mode capture populates signal and channel here.)

The over-the-air 802.11 frame begins at the Frame Control field. The BSSID display-filter field
is **`wlan.bssid`**:

```bash
tshark -r wpa2-lab.pcap -Y "frame.number==1" -T fields -e wlan.bssid   # -> 02:00:5e:20:00:01
```

Key idea: `radiotap.*` fields describe *how it was captured*; `wlan.*` fields describe *the frame
itself*. Signal strength (`radiotap.dbm_antsignal`) is radiotap's, not the frame's.

---

## Exercise 4 - Relate the join and isolate the handshake

Everything involving the station:

```bash
tshark -r wpa2-lab.pcap -Y 'wlan.addr == 02:00:5e:aa:00:42'
```

You see the ordered join: auth -> assoc -> the four EAPOL frames -> data.

Isolate the handshake (exactly four frames):

```bash
tshark -r wpa2-lab.pcap -Y "eapol"
```

Nonce ownership:

```bash
tshark -r wpa2-lab.pcap -Y "eapol" -T fields -e frame.number -e wlan.rsn.ie.pmkid 2>/dev/null
tshark -r wpa2-lab.pcap -Y "frame.number==6" -V | grep -i "WPA Key Nonce"   # Message 1 -> ANonce
tshark -r wpa2-lab.pcap -Y "frame.number==7" -V | grep -i "WPA Key Nonce"   # Message 2 -> SNonce
```

- **ANonce** is in **message 1** (and repeated in message 3), sent by the AP:
  `1bca8d9e1bca8d9e...` (first 8 bytes: **`1bca8d9e1bca8d9e`**).
- **SNonce** is in **message 2**, sent by the station: `5e7740a25e7740a2...`.

Reasoning: Wireshark needs both nonces plus the two MAC addresses to rebuild the PTK, and it
verifies message 2's MIC with the derived KCK. A capture missing message 2 cannot be decrypted no
matter how correct the passphrase.

---

## Exercise 5 - Prove the data is encrypted

```bash
tshark -r wpa2-lab.pcap -Y "wlan.fc.type_subtype==0x20" -T fields -e frame.number -e frame.protocols
```

Output:

```
10   radiotap:wlan_radio:wlan:data
11   radiotap:wlan_radio:wlan:data
```

Both data frames stop at `wlan:data` - there is no `llc:ip:udp`, because the payload is still
ciphertext. The verbose view shows a `CCMP parameters` block:

```bash
tshark -r wpa2-lab.pcap -Y "frame.number==11" -V | grep -iA2 "CCMP parameters"
```

```
CCMP parameters
    CCMP Ext. Initialization Vector: 0x000000000001
    Key Index: 0
```

- **PN / Ext IV of the AP-to-STA frame:** **`0x000000000001`**.
- **Why it cannot be read yet:** the Protected flag is set and the body is CCMP-encrypted with the
  temporal key (TK). Without a configured PSK + the handshake, Wireshark cannot derive the TK, so
  it can only show the CCMP header and the raw encrypted bytes.

---

## Exercise 6 - Decrypt with the passphrase

GUI: *Edit -> Preferences -> Protocols -> IEEE 802.11* -> **Enable decryption** -> *Decryption keys*
-> add `wpa-pwd` key `Highland-Marmot-2026:PEN210-LAB`.

CLI:

```bash
tshark -r wpa2-lab.pcap \
  -o "wlan.enable_decryption:TRUE" \
  -o 'uat:80211_keys:"wpa-pwd","Highland-Marmot-2026:PEN210-LAB"' \
  -Y "wlan.fc.type_subtype==0x20" -T fields -e frame.number -e frame.protocols
```

Output - the data frames now dissect all the way to UDP:

```
10   radiotap:wlan_radio:wlan:llc:ip:udp:data
11   radiotap:wlan_radio:wlan:llc:ip:udp:data
```

Read the decrypted conversation:

```bash
tshark -r wpa2-lab.pcap \
  -o "wlan.enable_decryption:TRUE" \
  -o 'uat:80211_keys:"wpa-pwd","Highland-Marmot-2026:PEN210-LAB"' \
  -Y "udp" -T fields -e frame.number -e ip.src -e ip.dst -e udp.srcport -e udp.dstport
```

```
10   192.168.50.50  192.168.50.1   40000  9999
11   192.168.50.1   192.168.50.50  9999   40000
```

- **Uplink (frame 10, STA -> AP):** `192.168.50.50:40000 -> 192.168.50.1:9999`.
- **Downlink (frame 11, AP -> STA):** `192.168.50.1:9999 -> 192.168.50.50:40000`.

Pitfall check: if you get empty output, the three usual causes are (1) *Enable decryption* not
ticked, (2) the SSID half of the key mistyped (it is the PBKDF2 salt - case-sensitive), or (3) a
missing handshake frame. Here the handshake is complete and the MIC verifies, so the key is
accepted.

---

## Exercise 7 - Extract the flag (capstone)

Dump the decrypted downlink payload:

```bash
tshark -r wpa2-lab.pcap \
  -o "wlan.enable_decryption:TRUE" \
  -o 'uat:80211_keys:"wpa-pwd","Highland-Marmot-2026:PEN210-LAB"' \
  -Y "wlan.fc.fromds==1 && udp" -x
```

The ASCII column of the hex dump reads:

```
200 OK FLAG{wpa2_psk_decrypted_in_wireshark}
```

**Flag:** `FLAG{wpa2_psk_decrypted_in_wireshark}`

One-liner that prints just the payload text:

```bash
tshark -r wpa2-lab.pcap \
  -o "wlan.enable_decryption:TRUE" \
  -o 'uat:80211_keys:"wpa-pwd","Highland-Marmot-2026:PEN210-LAB"' \
  -Y "wlan.fc.fromds==1 && udp" -T fields -e data.data \
  | xxd -r -p ; echo
```

GUI equivalent: right-click the decrypted frame 11 -> *Follow -> UDP Stream*; the AP's response
pane shows `200 OK FLAG{...}`.

The **uplink** frame (10, STA -> AP) requested it:

```bash
tshark -r wpa2-lab.pcap \
  -o "wlan.enable_decryption:TRUE" \
  -o 'uat:80211_keys:"wpa-pwd","Highland-Marmot-2026:PEN210-LAB"' \
  -Y "wlan.fc.tods==1 && udp" -T fields -e data.data | xxd -r -p ; echo
# -> GET /flag station=02005eaa0042
```

So the station asked `GET /flag` and the AP replied with the flag - both legible only after the
TK was derived from the passphrase and handshake.

---

## Self-check quiz

1. What is the practical difference between a capture filter and a display filter, and which one
   can lose you data?
2. Give the display filter that matches only 802.11 beacon frames.
3. Which EAPOL handshake messages must be present for Wireshark to decrypt WPA2-PSK traffic, and
   what does Wireshark verify with the KCK before trusting the derived key?
4. Why does the SSID matter when you enter a `wpa-pwd` key, even though you also type the SSID
   nowhere else?
5. Name one field that comes from the radiotap header rather than the over-the-air 802.11 frame.
6. In the capture, what does the `CCMP parameters -> Ext. Initialization Vector` represent?
7. You have the correct passphrase and the data frames, but no handshake was captured. Can
   Wireshark decrypt? Why or why not?
8. Which `tshark` flags set (a) a display filter, (b) a capture filter, and (c) a preference such
   as the decryption key list?
9. What is a coloring rule, and does applying one change the capture data?
10. Which WPA2 sub-key actually decrypts the data payload, and where in the key hierarchy does it
    come from?

### Answers

1. A **capture filter** (BPF, `tshark -f`) is applied in-kernel before frames are written to disk;
   anything it drops is **lost permanently**. A **display filter** (`tshark -Y`) is applied to an
   already-saved capture and is non-destructive. The capture filter is the one that can lose data.
2. `wlan.fc.type_subtype == 0x08`.
3. At least **message 2** plus **message 1 or 3** (so Wireshark has both the SNonce and the
   ANonce, and the MACs). Wireshark derives the PTK and then **verifies the EAPOL MIC** of the
   handshake with the **KCK**; only if it matches does it install and use the TK.
4. The SSID is the **salt** in `PMK = PBKDF2(HMAC-SHA1, passphrase, SSID, 4096, 32)`. The same
   passphrase under a different SSID yields a different PMK, hence a different PTK/TK. A wrong or
   mis-cased SSID fails exactly like a wrong password.
5. Any of: **dBm Antenna Signal** (`radiotap.dbm_antsignal`), **Channel/frequency**
   (`radiotap.channel.freq`), **data Rate**, or **FCS status** - metadata added by the capturing
   driver, not part of the transmitted frame.
6. The CCMP **Packet Number (PN)** carried in the frame's CCMP header (shown as the Extended IV).
   It is a per-key, monotonically increasing counter used to build the AES-CCM nonce and to
   provide replay protection; here the first protected frame in each direction shows
   `0x000000000001`.
7. **No.** Without the 4-way handshake Wireshark has no nonces (ANonce/SNonce) to derive the PTK,
   so it cannot compute the TK regardless of the passphrase. (You could still decrypt if you
   supplied the raw TK via the `tk` key type, which bypasses the handshake.)
8. (a) `-Y "<display filter>"`, (b) `-f "<capture filter>"`, (c) `-o "<pref>:<value>"`
   (e.g. `-o "wlan.enable_decryption:TRUE"` and the `uat:80211_keys` option).
9. A coloring rule paints frames that match a display filter with chosen colours (*View ->
   Coloring Rules*), evaluated top-down with first-match-wins. It is purely a display aid and
   **does not change** the capture data.
10. The **TK (Temporal Key, 128-bit)**. It is the last 16 bytes of the **PTK**, which is derived
    by the PRF from the **PMK**, the AP and STA MAC addresses, and the ANonce/SNonce exchanged in
    the handshake.
