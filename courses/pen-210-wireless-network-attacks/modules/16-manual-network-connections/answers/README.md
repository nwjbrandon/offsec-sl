# Answers: Manual Network Connections

Course: PEN-210 (Wireless Network Attacks) · Module 16 · Level 200 (OSWP)

Worked solutions to `lab/README.md`. Run everything from the `lab/` directory. All outputs are
deterministic, so your values match these exactly.

**Flag:** `OSWP210{psk_2d2eaed1cab6}`  (derived from the `PEN210-LAB` PSK; see Exercise 6)

---

## Exercise 1 — Derive the PSK

```bash
python3 build_wpa_conf.py psk PEN210-LAB    'WirelessLab2026!'
python3 build_wpa_conf.py psk PEN210-HIDDEN 'HiddenNode_77'
```
```
psk=2d2eaed1cab6ba68aa01ffce7a14108efe48c76a124c0497c148dda9e7b10466
psk=2d4b7efe9553abc0c1a7f5b6761f7ded89a92dca6a5baa5b452f2192572b394f
```

The identical command (real `wpa_passphrase PEN210-LAB 'WirelessLab2026!'` gives the same hash).

**Answer.** The two PSKs are completely different because the derivation is
`PBKDF2-HMAC-SHA1(passphrase, ssid, 4096, 32)` — the **SSID is the salt**. Different passphrases *and*
different SSIDs both change every hex digit. The practical consequence: a correct passphrase paired
with a mistyped SSID derives the wrong key and fails the 4-way handshake.

## Exercise 2 — Build a config for every network type

```bash
python3 build_wpa_conf.py build --type open   --ssid PEN210-OPEN
python3 build_wpa_conf.py build --type psk    --ssid PEN210-LAB    --passphrase 'WirelessLab2026!'
python3 build_wpa_conf.py build --type hidden --ssid PEN210-HIDDEN --passphrase 'HiddenNode_77'
python3 build_wpa_conf.py build --type enterprise --ssid PEN210-CORP \
     --identity labuser --password 'R@dius_pw1' --ca-cert /etc/ssl/certs/lab-ca.pem
```

The distinguishing lines (reference copies in `samples/`):

| Type | The line(s) that make it this type |
|------|------------------------------------|
| **open** | `key_mgmt=NONE` **and no `psk`** |
| **WPA2-PSK** | `key_mgmt=WPA-PSK` + `proto=RSN` + `psk=<64 hex>` |
| **hidden** | the WPA2-PSK block **plus `scan_ssid=1`** (the only difference) |
| **enterprise** | `key_mgmt=WPA-EAP`, `eap=PEAP`, `identity/password`, `phase2="auth=MSCHAPV2"`, and the security-critical **`ca_cert="..."`** (+ `altsubject_match`) |

**Answer.** Open vs PSK is `key_mgmt` and the presence/absence of a key. Hidden is a plain PSK block
with a single extra line, `scan_ssid=1`, which makes the client *actively probe* for the non-broadcast
name instead of only listening for beacons. Enterprise is defined by `key_mgmt=WPA-EAP` and the EAP
fields, and the line that makes it *secure* is `ca_cert` (server-certificate validation).

## Exercise 3 — Lint the configs

```bash
for f in samples/*.conf; do echo "== $f =="; python3 build_wpa_conf.py validate "$f"; echo "exit=$?"; done
```
```
== samples/open.conf ==
[OK] samples/open.conf: no blocking errors (1 network block(s))
exit=0
== samples/wpa2-psk.conf ==
[OK] samples/wpa2-psk.conf: no blocking errors (1 network block(s))
exit=0
== samples/hidden.conf ==
[note] network #1: scan_ssid=1 set (correct for a hidden/non-broadcast SSID)
[OK] samples/hidden.conf: no blocking errors (1 network block(s))
exit=0
== samples/wpa2-enterprise.conf ==
[OK] samples/wpa2-enterprise.conf: no blocking errors (1 network block(s))
exit=0
== samples/broken.conf ==
[note] network #2: WPA-EAP without ca_cert - the client will NOT validate the RADIUS server cert ...
[FAIL] network #1: quoted PSK passphrase must be 8..63 chars (got 5)
[FAIL] network #3: open network (key_mgmt=NONE) must not carry a psk
exit=1
```

**Answer.** `open.conf`, `wpa2-psk.conf`, `hidden.conf`, `wpa2-enterprise.conf` all pass with
**exit code 0**. `broken.conf` fails with **exit code 1**. The hidden config's `[note]` is informational,
not an error: `scan_ssid=1` is exactly what a hidden/non-broadcast SSID needs, so the validator confirms
it rather than flagging it.

## Exercise 4 — Read the connection state from fixtures

```bash
grep wpa_state fixtures/wpa_cli_status_*.txt
```
```
wpa_cli_status_associating.txt:wpa_state=ASSOCIATING
wpa_cli_status_4way.txt:wpa_state=4WAY_HANDSHAKE
wpa_cli_status_completed.txt:wpa_state=COMPLETED
wpa_cli_status_disconnected.txt:wpa_state=DISCONNECTED
```

Pipeline order of the active states:

```
ASSOCIATING  ->  4WAY_HANDSHAKE  ->  COMPLETED
(sending assoc  (proving the PSK   (associated + keyed,
 request)        and deriving the   Layer 2 up)
                 PTK)
```

Extract the IP from the COMPLETED fixture:

```bash
grep ip_address fixtures/wpa_cli_status_completed.txt
# ip_address=192.168.50.42
```

**Answer.** `ASSOCIATING` = the client is sending its association request; `4WAY_HANDSHAKE` = associated
and now running the WPA2 key handshake to prove the PSK and derive the PTK/GTK; `COMPLETED` = the
handshake finished, keys are installed, **Layer 2 is up**. Only the COMPLETED fixture carries an IP
(`ip_address=192.168.50.42`). The earlier states have no IP because an address is a **Layer-3 / DHCP**
fact that only exists *after* the link reaches COMPLETED and a DHCP client runs — `DISCONNECTED` (bssid
`00:00:00:00:00:00`, freq 0) obviously has none either.

## Exercise 5 — Find and explain the three mistakes in `broken.conf`

The validator flags network #1 and network #3 as `[FAIL]` and network #2 as a `[note]`. Opening the
file confirms the three defects:

1. **network #1 — `psk="short"`.** A quoted PSK passphrase must be **8..63 characters**; `short` is 5.
   *What goes wrong:* `wpa_supplicant` rejects the block at parse time (or the AP never completes the
   handshake), so the network is simply never attempted/joined.
2. **network #3 — open network carrying a `psk`.** `key_mgmt=NONE` with a `psk=` line is contradictory.
   *What goes wrong:* an open network uses no key material; the stray `psk` is meaningless and signals a
   copy-paste error — at best ignored, at worst the block is malformed and skipped.
3. **network #2 — `WPA-EAP` with no `ca_cert`.** (Reported as a `[note]`, but it is the most dangerous
   defect.) *What goes wrong:* the supplicant validates **no** server certificate, so it will send the
   `labuser` credentials to **any** RADIUS server that answers — exactly the evil-twin misconfiguration
   Module 11 attacks. The connection "works", which is what makes it dangerous.

**Answer.** Short PSK (breaks the PSK block), `psk` on an open network (contradictory/garbage), and
enterprise without server-certificate validation (silently insecure). The first two stop the
connection; the third lets it succeed *insecurely*.

## Exercise 6 — Diagnose the wrong-key failure, and recover the flag

Success path (`journalctl_success.txt`) ends cleanly:

```
wlan0: Associated with 24:a4:3c:10:20:30
wlan0: WPA: Key negotiation completed with 24:a4:3c:10:20:30 [PTK=CCMP GTK=CCMP]
wlan0: CTRL-EVENT-CONNECTED - Connection to 24:a4:3c:10:20:30 completed [id=0 id_str=]
```

Wrong-key path (`journalctl_wrongkey.txt`) reaches **Associated**, then dies in the handshake:

```
wlan0: Associated with 24:a4:3c:10:20:30
wlan0: WPA: 4-Way Handshake failed - pre-shared key may be incorrect
wlan0: CTRL-EVENT-SSID-TEMP-DISABLED id=0 ssid="PEN210-LAB" auth_failures=1 duration=10 reason=WRONG_KEY
wlan0: CTRL-EVENT-DISCONNECTED bssid=24:a4:3c:10:20:30 reason=15
```

And `iw_event_wrongkey.txt` shows the same thing from the kernel's side — auth and assoc succeed, then:

```
wlan0 (phy #0): auth ... status: 0: Successful
wlan0 (phy #0): assoc ... status: 0: Successful
wlan0 (phy #0): connected to 24:a4:3c:10:20:30
wlan0 (phy #0): disconnected (by AP) reason: 15: 4WAY_HANDSHAKE_TIMEOUT
```

**Answer.** A wrong PSK fails at the **4-way handshake**, not at authentication or association. Both
`auth ... status: 0: Successful` and `assoc ... status: 0: Successful` appear in *both* captures,
because Open-System authentication and association do **not** check the key — they only establish the
802.11 relationship. The PSK is first exercised when the 4-way handshake tries to confirm both sides
derived the same PTK from the same PMK; a mismatch produces
`WPA: 4-Way Handshake failed - pre-shared key may be incorrect`, `reason=WRONG_KEY`, and the AP's
`reason: 15 (4WAY_HANDSHAKE_TIMEOUT)`. That is why "wrong password" is a *handshake* symptom.

Recover the flag:

```bash
python3 build_wpa_conf.py flag
```
```
ssid       = PEN210-LAB
passphrase = WirelessLab2026!
psk        = 2d2eaed1cab6ba68aa01ffce7a14108efe48c76a124c0497c148dda9e7b10466
flag       = OSWP210{psk_2d2eaed1cab6}
```

**Flag:** `OSWP210{psk_2d2eaed1cab6}`. It is `OSWP210{psk_<first 12 hex of the PEN210-LAB PSK>}`, so you
can only produce it by deriving the PSK correctly (it is not stored in any file).

## Exercise 7 — (OPTIONAL, hardware-dependent) Connect to your OWN network

Only against an AP **you own**. Reference walkthrough (substitute your own `wlan0`, SSID, passphrase):

```bash
# 1. build and protect the config
python3 build_wpa_conf.py build --type psk --ssid 'MyHomeAP' --passphrase 'my-own-passphrase' \
     | sudo tee /etc/wpa_supplicant/wpa_supplicant-wlan0.conf
sudo chmod 600 /etc/wpa_supplicant/wpa_supplicant-wlan0.conf

# 2. free the interface + clear radio blocks
sudo systemctl stop NetworkManager
sudo rfkill unblock wifi
sudo ip link set wlan0 up

# 3. associate
sudo wpa_supplicant -B -i wlan0 -D nl80211 -c /etc/wpa_supplicant/wpa_supplicant-wlan0.conf
wpa_cli -i wlan0 status | grep wpa_state       # watch it reach COMPLETED

# 4. lease + verify
sudo dhclient -v wlan0
ip addr show wlan0
ping -c3 <your-gateway>

# 5. restore
sudo pkill wpa_supplicant
sudo systemctl start NetworkManager
```

**Expected.** `wpa_cli status` moves SCANNING → ASSOCIATING → 4WAY_HANDSHAKE → COMPLETED (the same
ladder as the fixtures), `ip addr` shows your DHCP lease, and the gateway pings. If you stall at
4WAY_HANDSHAKE, your PSK/SSID is wrong (Exercise 6); if you reach COMPLETED but cannot ping, you skipped
DHCP (Exercise 4). If you have no hardware, the fixtures are the exact offline substitute and Exercises
1-6 are the assessable work.

---

## Self-check quiz

1. List the stages of a WPA2-PSK manual connection in order, from bringing the interface up to a
   verified IP connection. Which tool owns DHCP?
2. What exactly does `wpa_passphrase` compute, and why does the same passphrase on two differently-named
   networks give two different PSKs?
3. In `wpa_supplicant.conf`, what single line distinguishes a hidden-SSID block from an ordinary
   WPA2-PSK block, and why is it needed?
4. You see `wpa_state=COMPLETED` but `ping` to the gateway fails and `ip addr` shows no IPv4 address.
   What did you forget, and why does COMPLETED not imply connectivity?
5. A connection stalls at `wpa_state=4WAY_HANDSHAKE` and `iw event` shows `reason: 15`. What is the most
   likely cause? Why do the preceding `auth` and `assoc` events still report `status: 0: Successful`?
6. Which `wpa_supplicant.conf` lines make a WPA2-Enterprise block actually *secure* against an evil
   twin, and what happens if you omit them?
7. Why is it good practice to store the 64-hex `psk=` value rather than the plaintext passphrase, and
   what file permission should the config have?
8. Give two reasons you would connect manually with `wpa_supplicant` instead of letting NetworkManager
   do it on an assessment box.
9. For the OSWP specifically, where does manual association fit into the workflow after you have cracked
   a key?
10. How does your (authorised) manual association appear to a network operator's monitoring, and what
    one client setting makes a *hidden*-network association noisier on the air?

### Quiz answers

1. **interface up (`ip link set wlan0 up`) → scan → Open-System authentication → association → 4-way
   handshake → `wpa_state=COMPLETED` (Layer 2) → DHCP → verify (`ping`/`curl`).** `wpa_supplicant` owns
   everything through COMPLETED; **DHCP is owned by a separate client, `dhclient` or `dhcpcd`**.
2. It computes the 256-bit PSK = `PBKDF2-HMAC-SHA1(passphrase, ssid, 4096, 32)`, printed as 64 hex
   chars. The **SSID is the salt**, so the same passphrase on a different SSID produces a different PSK.
3. `scan_ssid=1`. A hidden AP does not advertise its SSID in beacons, so the client must **actively
   probe for the name**; `scan_ssid=1` enables that directed probing. Without it the client only listens
   passively and never finds the network.
4. You forgot to run a **DHCP client**. `COMPLETED` is a **Layer-2** success (associated and keyed); an
   IP address is a Layer-3 fact that only appears after `dhclient`/`dhcpcd` obtains a lease.
5. A **wrong PSK** (or a correct passphrase derived against the wrong SSID). Open-System auth and
   association succeed because they establish the 802.11 relationship **without checking the key**; the
   key is only exercised in the 4-way handshake, which then times out (`reason 15`,
   `4-Way Handshake failed - pre-shared key may be incorrect`, `WRONG_KEY`).
6. **`ca_cert`** (validate the RADIUS server certificate) plus **`domain_suffix_match` /
   `altsubject_match`** (pin the server name). Omit them and the supplicant validates no certificate and
   will send credentials to any server that answers — an evil twin harvests them and the connection
   still "works".
7. The hex PSK keeps the human-memorable **cleartext passphrase** out of the file (it may be reused
   elsewhere), while still granting network access — so the config should be `chmod 600`
   (owner-read/write only).
8. Any two of: it does **not auto-join** saved/rogue networks (evil-twin safety); it gives **precise
   control** (specific BSSID/channel/key) and **full visibility** of where the connection stalls; and it
   does not **fight you for the adapter** you just used in monitor mode.
9. It is the **final step**: after recovering the key you must **associate with the target AP and prove
   it** (e.g. fetch a proof file over the link). In the lab you validate a recovered key by associating
   to **your own** AP the same way.
10. A WIDS/Kismet sees your station's **probe requests, authentication/association frames, the 4-way
    handshake (EAPOL)**, and the resulting **DHCP lease** tying your MAC/hostname to an IP — a new
    station joining is a logged event, and repeated wrong-key retries look like brute-force noise.
    **`scan_ssid=1`** (hidden network) makes it noisier, because the client **transmits the hidden SSID's
    name** in directed probes instead of listening passively.
