# Manual Network Connections

Course: PEN-210 (Wireless Network Attacks) · Module 16 · Level 200 (OSWP)

> Official description: *Spot suspicious behavior, avoid insecure automatic connections, and configure
> connections securely to reduce the risk of wireless network attacks.*

Every earlier module in this course took the radio *away* from the host's network manager: you put the
adapter into monitor mode (04), captured and dissected frames (05-06), cracked a PSK or PMKID offline
(07-08), attacked WPS (09), studied rogue/evil-twin detection (10), WPA-Enterprise (11), captive
portals (12), and identified chipsets and drivers (15). This final module closes the loop and does the
one thing none of those did: it **connects you to a network, by hand, from the command line**, with no
GUI and no NetworkManager deciding things for you.

For the OSWP that is not a nicety — it is the last step of the exam workflow. After you recover a key
(the whole point of the earlier cracking modules), you must **associate with the target AP and prove
it**, e.g. by fetching a proof file over the link. The managed-mode association you are about to learn
is how you validate a recovered key against **your own** lab AP. It is also the defensive half of the
module's official description: once you understand exactly what `wpa_supplicant` does on your behalf,
you can see *why* automatic reconnection and unauthenticated networks are dangerous, and configure a
client that does not fall for an evil twin.

This module teaches the **`wpa_supplicant` workflow**: write a `wpa_supplicant.conf`, bring the
interface up with `iw`/`ip`, start the supplicant so it authenticates and associates, obtain a DHCP
lease, verify connectivity, and troubleshoot with `wpa_cli`, `iw event`, and `journalctl`. The core
lab is **100% offline and needs no radio**: you build and lint config files with a pinned pure-Python
script, and you diagnose connection state from saved `wpa_cli`/`iw`/`journalctl` fixtures. A clearly
marked optional section performs the real association **against a network you own**.

## Learning objectives

By the end of this module you should be able to:

1. **Explain the manual-connection pipeline** — interface up → scan → authenticate → associate →
   4-way handshake → DHCP → verify — and name which tool owns each step.
2. **Write a correct `wpa_supplicant.conf`** for an open, WPA2-PSK, WPA2-Enterprise (PEAP/MSCHAPv2),
   and hidden-SSID network, and derive a PSK with `wpa_passphrase` (PBKDF2-HMAC-SHA1, 4096 rounds).
3. **Bring up the link by hand** with `ip link`/`iw`, start `wpa_supplicant`, and obtain a lease with
   `dhclient`/`dhcpcd`, then confirm Layer-2 and Layer-3 connectivity.
4. **Read connection state** from `wpa_cli status`, `iw dev`/`iw link`, and `iw event`, and map
   `wpa_state` values (SCANNING → ASSOCIATING → 4WAY_HANDSHAKE → COMPLETED) to where you are.
5. **Diagnose the common failures** — wrong PSK (4-way handshake timeout / `reason=15` / `WRONG_KEY`),
   missing scan for a hidden SSID, rfkill/interface-down, no DHCP — from log and event output.
6. **Describe the security angle**: why auto-join and open networks are risky, how a careful manual
   client config (certificate validation, no stale profiles) resists evil twins, and how a learner's
   own association attempts appear to a network operator.

## Background

### Why connect by hand at all

On a desktop, NetworkManager (or `iwd`, or `systemd-networkd`) hides the entire sequence below behind a
click. That is convenient and, on an assessment box, a problem:

- It **auto-joins** saved networks, which is exactly the behaviour an evil twin exploits (Module 10).
- It may **fight you** for the adapter you just used in monitor mode, flipping it back to managed or
  re-enabling a radio you disabled.
- It gives you **no precise control or visibility**: you cannot say "associate with *this* BSSID, on
  *this* channel, with *this* key, and tell me exactly where it stalls."

Doing it manually with `wpa_supplicant` gives you that control and makes every step observable — which
is both the OSWP skill (associate to a target, prove the key) and the way to *understand* the risks the
module asks you to mitigate. On many assessment distros you will first stop the manager for the
interface:

```bash
sudo systemctl stop NetworkManager        # or: nmcli dev set wlan0 managed no
sudo rfkill unblock wifi                   # make sure the radio is not soft/hard blocked
```

### The manual-connection pipeline

A WPA2-PSK connection is a fixed sequence of events. Learn it once and every tool and log line below
has an obvious place:

```
 your tools            802.11 / IP event                         owned by
 ----------            -----------------------------------       ------------------
 ip link set up   ->   interface administratively UP             ip / iproute2
 iw dev / scan    ->   probe + hear beacons, pick BSSID/channel  wpa_supplicant (auto)
 (config load)    ->   Open-System AUTHENTICATION (802.11)       wpa_supplicant
                  ->   ASSOCIATION request/response              wpa_supplicant
                  ->   4-WAY HANDSHAKE (prove PSK, derive PTK)   wpa_supplicant
                  ->   wpa_state = COMPLETED  (link is up, L2)   wpa_supplicant
 dhclient wlan0   ->   DHCP DISCOVER/OFFER/REQUEST/ACK -> lease  dhclient / dhcpcd
 ping / curl      ->   L3 reachability + proof                   you
```

Two facts matter for troubleshooting. First, **`wpa_state=COMPLETED` is a Layer-2 success only** — you
are associated and the keys are installed, but you still have **no IP address** until DHCP runs. People
constantly mistake "COMPLETED" for "connected to the internet". Second, the **4-way handshake is where
a wrong PSK dies**: authentication and association both *succeed* with the wrong key (they do not check
it), and only the handshake fails — which is why a wrong password shows up as a handshake timeout, not
an "auth failed".

### `wpa_supplicant`, `wpa_passphrase`, and `wpa_cli`

- **`wpa_supplicant`** is the IEEE 802.11 supplicant daemon: it does the scanning, authentication,
  association, the WPA/WPA2/WPA3 key handshakes, and 802.1X/EAP for enterprise. It is driven by a
  config file, one `network={ ... }` block per network.
- **`wpa_passphrase`** turns a human passphrase into the 256-bit **PSK** the config wants. The PSK is
  `PBKDF2-HMAC-SHA1(passphrase, ssid, 4096, 32)` — note it is salted with the **SSID**, so the same
  passphrase yields a different PSK on a differently-named network. Storing the hex PSK rather than the
  plaintext keeps the cleartext passphrase out of the file.
- **`wpa_cli`** is the control-interface client: `wpa_cli status`, `wpa_cli reconfigure`,
  `wpa_cli list_networks`, `wpa_cli scan`/`scan_results`. It talks to the running daemon over the
  `ctrl_interface` socket, so your config must set `ctrl_interface=/run/wpa_supplicant`.

### Anatomy of `wpa_supplicant.conf`

The file has a short global header and one block per network:

```conf
ctrl_interface=/run/wpa_supplicant     # socket wpa_cli connects to
ctrl_interface_group=0
update_config=1                        # allow wpa_cli to write changes back
country=US                             # regulatory domain (channel/power rules)

network={
    ssid="PEN210-LAB"                  # quoted text, or raw hex with no quotes
    key_mgmt=WPA-PSK                   # NONE (open) | WPA-PSK | WPA-EAP | SAE (WPA3)
    proto=RSN                          # RSN = WPA2; add WPA for mixed/legacy
    pairwise=CCMP                      # CCMP = AES; TKIP only for legacy
    group=CCMP
    psk=2d2eaed1cab6...                # 64-hex PSK, OR "quoted passphrase"
}
```

The **four shapes** you must be able to write from memory:

| Network | Minimal distinguishing lines |
|---------|------------------------------|
| **Open** | `key_mgmt=NONE` and **no** `psk` |
| **WPA2-PSK** | `key_mgmt=WPA-PSK`, `proto=RSN`, `psk=<64-hex or "passphrase">` |
| **Hidden SSID** | as WPA2-PSK **plus `scan_ssid=1`** (so the client actively probes for the name) |
| **WPA2-Enterprise** | `key_mgmt=WPA-EAP`, `eap=PEAP`, `identity=`, `password=`, **`ca_cert=`**, `phase2="auth=MSCHAPV2"` |

The enterprise line that matters for *this course* is **`ca_cert`** (plus `domain_suffix_match` or
`altsubject_match`). Without it the supplicant validates no server certificate and will hand your
credentials to any RADIUS server — the precise evil-twin misconfiguration Module 11 attacks. A secure
manual client config always pins the CA and the server name.

## Technique walkthroughs

All config-building and log-reading below is reproducible **offline** with the lab's pinned Python
helper (`build_wpa_conf.py`) and the saved fixtures in `lab/fixtures/`. The live `ip`/`iw`/`dhclient`
commands in sections 4-6 require a radio and are run **only against a network you own** — they are
marked as such. Read these as methodology, not as answers to paste.

### 1. Derive the PSK (what `wpa_passphrase` does)

```bash
wpa_passphrase PEN210-LAB 'WirelessLab2026!'
```
```
network={
	ssid="PEN210-LAB"
	#psk="WirelessLab2026!"
	psk=2d2eaed1cab6ba68aa01ffce7a14108efe48c76a124c0497c148dda9e7b10466
}
```

`wpa_passphrase` prints a ready-made block; the 64-hex `psk=` line is the PBKDF2 output. The offline lab
reproduces this exact derivation with no binary dependency:

```bash
python3 build_wpa_conf.py psk PEN210-LAB 'WirelessLab2026!'
# psk=2d2eaed1cab6ba68aa01ffce7a14108efe48c76a124c0497c148dda9e7b10466
```

Both give the identical hash because both compute `PBKDF2-HMAC-SHA1(passphrase, ssid, 4096, 32)`. Change
one character of the SSID or the passphrase and every hex digit changes.

### 2. Build the config for each network type

Generate and inspect a block for each shape (offline, deterministic):

```bash
python3 build_wpa_conf.py build --type psk    --ssid PEN210-LAB    --passphrase 'WirelessLab2026!'
python3 build_wpa_conf.py build --type open   --ssid PEN210-OPEN
python3 build_wpa_conf.py build --type hidden --ssid PEN210-HIDDEN --passphrase 'HiddenNode_77'
python3 build_wpa_conf.py build --type enterprise --ssid PEN210-CORP \
     --identity labuser --password 'R@dius_pw1' --ca-cert /etc/ssl/certs/lab-ca.pem
```

Compare the outputs line by line against the table above. The open block has `key_mgmt=NONE` and no
key; the hidden block is the PSK block plus `scan_ssid=1`; the enterprise block carries `eap`,
`identity`, `password`, `ca_cert` and `phase2`. Pinned reference copies live in `lab/samples/`.

### 3. Lint before you deploy

A tiny syntax or logic error (a short passphrase, a `psk` on an open network, a missing `ca_cert`)
costs you a confusing failure on real hardware. Lint first:

```bash
python3 build_wpa_conf.py validate samples/wpa2-psk.conf     # -> [OK]
python3 build_wpa_conf.py validate samples/broken.conf       # -> [FAIL] ...
```

The validator flags the mistakes that actually stop or weaken a connection — an 8..63-char passphrase
rule, PSK presence/format, an open network carrying a key, and an enterprise block with no server-cert
validation.

### 4. (Hardware, your own network) Bring the interface up and associate

> **Live steps. Run only against a network you own and control.** Nothing here attacks anything; it is
> the ordinary act of joining your own AP from the CLI.

```bash
sudo rfkill unblock wifi                         # clear any soft/hard radio block
sudo ip link set wlan0 up                        # interface administratively UP
iw dev wlan0 link                                # "Not connected." yet
sudo iw dev wlan0 scan | grep -E 'SSID|signal'   # optional: see what's on air

# start the supplicant against your config (foreground -d = verbose, good for learning)
sudo wpa_supplicant -i wlan0 -c /etc/wpa_supplicant/wpa_supplicant-wlan0.conf -d
# or background + driver nl80211:
sudo wpa_supplicant -B -i wlan0 -D nl80211 -c /etc/wpa_supplicant/wpa_supplicant-wlan0.conf
```

Watch it progress: the daemon scans, authenticates, associates, and runs the 4-way handshake. When it
prints `CTRL-EVENT-CONNECTED`, Layer 2 is up.

### 5. (Hardware, your own network) Get a lease and verify

`wpa_state=COMPLETED` is **not** an IP address. Run a DHCP client:

```bash
sudo dhclient -v wlan0            # ISC client; or: sudo dhcpcd wlan0
ip addr show wlan0                # confirm an IPv4 address appeared
ip route                          # confirm a default route via the AP
ping -c3 192.168.50.1            # L3 to the gateway (your own lab gateway)
curl -s http://192.168.50.1/     # app-layer reachability / proof fetch on your own AP
```

If you want the whole thing wired together on a systemd box, `systemctl enable --now
wpa_supplicant@wlan0` plus a `networkd`/`dhcpcd` unit does steps 4-5 at boot — but for learning and for
the exam, driving it by hand is the point.

### 6. Read the state: `wpa_cli`, `iw`, `journalctl`

These are your eyes. Each fixture in `lab/fixtures/` is real-shaped output you can parse offline.

**`wpa_cli status`** — the single most useful command. The `wpa_state` field tells you exactly where
you are:

```bash
wpa_cli -i wlan0 status
```
```
ssid=PEN210-LAB
key_mgmt=WPA2-PSK
wpa_state=COMPLETED            # <- associated + keyed (L2 up)
ip_address=192.168.50.42       # <- present only once DHCP has run
bssid=24:a4:3c:10:20:30
freq=2437
```

State ladder: `DISCONNECTED → SCANNING → AUTHENTICATING → ASSOCIATING → ASSOCIATED →
4WAY_HANDSHAKE → GROUP_HANDSHAKE → COMPLETED`. If you are **stuck at `4WAY_HANDSHAKE`**, suspect the
PSK. If you see `COMPLETED` but **no `ip_address`**, you forgot DHCP.

**`iw`** — the mac80211/nl80211 state of the radio itself:

```bash
iw dev                  # interface, MAC, type (managed), current channel
iw dev wlan0 link       # BSSID, SSID, signal, bitrate when connected
iw event -t             # live stream: scan/auth/assoc/connected/disconnected + reason codes
```

`iw event` is where disconnect **reason codes** surface — e.g. `reason: 15: 4WAY_HANDSHAKE_TIMEOUT`,
the classic wrong-PSK signature.

**`journalctl`** — the supplicant's own narrative:

```bash
journalctl -u wpa_supplicant -f        # follow; or -n 20 for the last lines
```

A healthy run ends in `WPA: Key negotiation completed ... [PTK=CCMP GTK=CCMP]` then
`CTRL-EVENT-CONNECTED`. A wrong key ends in `4-Way Handshake failed - pre-shared key may be incorrect`
and `reason=WRONG_KEY`.

### 7. Troubleshoot from the evidence

Map symptom → cause → fix:

| Symptom (in `status`/`iw event`/`journalctl`) | Likely cause | Fix |
|------------------------------------------------|--------------|-----|
| stuck at `wpa_state=4WAY_HANDSHAKE`, `reason=15`, `WRONG_KEY` | wrong PSK (or wrong SSID→wrong PSK salt) | re-derive the PSK with the exact SSID; check for trailing spaces |
| `wpa_state=SCANNING` forever, no beacons for your SSID | SSID is **hidden** | add `scan_ssid=1` to the block |
| interface won't come up / no scan | `rfkill` soft/hard block, or iface down | `rfkill unblock wifi`; `ip link set wlan0 up` |
| `wpa_cli` can't connect to the daemon | `ctrl_interface` missing/mismatched | set `ctrl_interface=/run/wpa_supplicant`, `-i` the right iface |
| `COMPLETED` but no connectivity | no DHCP lease | run `dhclient`/`dhcpcd`; check `ip addr`, `ip route` |
| enterprise auth fails / cert warning | wrong/absent `ca_cert`, bad `identity`/`phase2` | fix CA path and `altsubject_match`; confirm PEAP/MSCHAPv2 |
| NetworkManager keeps re-taking the iface | manager still owns it | `systemctl stop NetworkManager` or set iface unmanaged |

## Tools reference

Pin these for reproducibility. The offline lab needs only Python 3; the rest are for the live path on
your own network.

| Tool | Version | Role | One-line example |
|------|---------|------|------------------|
| Python | 3.8+ | offline config build/lint + PSK derivation (lab) | `python3 build_wpa_conf.py psk PEN210-LAB 'pw'` |
| wpa_supplicant | `2.10`+ | the 802.11 supplicant daemon | `wpa_supplicant -B -i wlan0 -c wpa.conf` |
| wpa_passphrase | (with wpa_supplicant) | passphrase → 64-hex PSK | `wpa_passphrase MyNet 'secret'` |
| wpa_cli | (with wpa_supplicant) | control/status client | `wpa_cli -i wlan0 status` |
| iw | `5.19`+ | nl80211 radio state + events | `iw dev wlan0 link`; `iw event -t` |
| iproute2 (`ip`) | any modern | interface/addr/route | `ip link set wlan0 up` |
| rfkill | any modern | clear radio blocks | `rfkill unblock wifi` |
| dhclient / dhcpcd | ISC `4.4`+ / `10`+ | obtain a DHCP lease | `dhclient -v wlan0` |
| journalctl | systemd | read the supplicant's log | `journalctl -u wpa_supplicant -f` |

Key `wpa_supplicant.conf` fields:

| Field | Meaning |
|-------|---------|
| `ssid` | network name, `"quoted"` text or raw hex |
| `key_mgmt` | `NONE` / `WPA-PSK` / `WPA-EAP` / `SAE` (WPA3) / `FT-PSK` (roaming) |
| `psk` | 64-hex PSK **or** `"8..63-char passphrase"` |
| `proto` / `pairwise` / `group` | `RSN` (WPA2), `CCMP` (AES) — add `WPA`/`TKIP` only for legacy |
| `scan_ssid=1` | actively probe for a hidden/non-broadcast SSID |
| `eap` / `identity` / `password` / `phase2` | 802.1X EAP method and inner auth (enterprise) |
| `ca_cert` / `domain_suffix_match` / `altsubject_match` | validate & pin the RADIUS server (do not omit) |
| `bssid` | lock the block to one AP radio (useful to pick your own target) |
| `priority` | higher wins when several blocks match |

## Common pitfalls

- **Thinking `COMPLETED` means "online".** It means associated and keyed at Layer 2. You have no IP
  until a DHCP client runs. Always finish with `dhclient`/`dhcpcd` and check `ip addr`/`ip route`.
- **Blaming "authentication" for a wrong password.** Open-System auth and association succeed
  regardless of the key; the wrong PSK only fails the **4-way handshake** (`reason=15`, `WRONG_KEY`).
  Read the right line.
- **Forgetting `scan_ssid=1` for a hidden network.** Without it the client only listens for beacons,
  never hears the (silent) SSID, and sits in `SCANNING` forever.
- **Wrong SSID → wrong PSK.** The PSK is salted with the SSID. A perfect passphrase with a mistyped
  SSID derives a different key and fails the handshake. Re-derive with the exact name.
- **Leaving NetworkManager running.** It re-grabs the interface, flips it back to managed, or auto-joins
  a saved network mid-experiment. Stop it or mark the iface unmanaged.
- **Omitting `ca_cert` on enterprise.** The connection "works", but you have disabled the one check that
  stops an evil twin from harvesting your credentials. Always pin the CA and server name.
- **Storing the plaintext passphrase in a world-readable file.** Use the 64-hex `psk=` form and
  `chmod 600` the config; it still grants network access, but it keeps the cleartext out.
- **rfkill.** A soft or hard radio block silently stops everything before it starts. `rfkill list` /
  `rfkill unblock wifi` is the first thing to check when "nothing happens".

## Detection and mitigation

This module is mostly defensive to begin with — but connecting is still an *active* act on the air, so
it is worth being honest about how it looks to an operator, and how a careful client config reduces
your own risk.

### How a manual association looks to a network operator

Associating is not stealthy, even to your own monitoring. A defender running Kismet or a WIDS
(Modules 10/14) sees, for your station MAC:

- **Probe requests** — especially loud if you set `scan_ssid=1`, because the client actively **transmits
  the hidden SSID's name** in directed probes rather than passively listening. Probing by name for a
  non-broadcast network is itself a signal.
- **Authentication and association frames** to a specific BSSID, then the **4-way handshake** (the same
  EAPOL frames the cracking modules harvested) — a new station joining is a logged event on any managed
  AP, and repeated failed handshakes (wrong-key retries) stand out as brute-force-like noise.
- **A new DHCP lease** on the wired side, tying your MAC and hostname to an IP in the server logs.

MAC randomisation and not probing for hidden SSIDs reduce this footprint, but on a network you are
authorised to test you should expect your association to be fully visible — that is normal and correct.

### Mitigation: configure clients that resist wireless attacks

The defensive thrust of the module's description is a client you configure, by hand, to *not* do the
dangerous things:

- **Disable promiscuous auto-join.** The evil-twin lure (Module 10) works because devices silently
  rejoin any saved SSID by name. A manual `wpa_supplicant` client only connects to the blocks you wrote;
  remove stale/`PEN210-OPEN`-style profiles and avoid "connect automatically to open networks".
- **Pin the server on enterprise.** Always set `ca_cert` plus `domain_suffix_match`/`altsubject_match`
  so the supplicant validates the RADIUS certificate and server name. This is the single configuration
  that defeats an evil twin on WPA-Enterprise; without it the client authenticates the *passphrase* or
  hands over credentials to an impostor.
- **Prefer WPA2/WPA3 + PMF; avoid open networks.** Open (`key_mgmt=NONE`) networks give no
  confidentiality and are the natural home of captive-portal and MITM attacks (Modules 12/13). Use
  `key_mgmt=SAE` (WPA3) with PMF where the AP supports it; treat open SSIDs as hostile transport.
- **Lock to a known BSSID when it matters.** Setting `bssid=` in a block prevents the client from
  roaming onto a same-named rogue radio.
- **Protect the config.** `chmod 600` the file and store the hex PSK, not the plaintext passphrase, so
  a casual read of the file does not surrender the cleartext.

MITRE ATT&CK: validating a recovered key by associating is part of the adversary's **Initial Access via
wireless** path; the defensive counterpart — pinning server certificates and disabling auto-join —
hardens clients against **Adversary-in-the-Middle (T1557)** and rogue-AP lures.

## Key takeaways

- The manual pipeline is fixed: **iface up → scan → authenticate → associate → 4-way handshake →
  COMPLETED (L2) → DHCP (L3) → verify.** Know which tool owns each step.
- `wpa_supplicant` is driven by `wpa_supplicant.conf`, one `network={}` block per network. Memorise the
  four shapes: open (`key_mgmt=NONE`), WPA2-PSK, hidden (`+scan_ssid=1`), enterprise (`WPA-EAP` + EAP +
  **`ca_cert`**).
- The **PSK is `PBKDF2-HMAC-SHA1(passphrase, ssid, 4096, 32)`** — salted with the SSID. `wpa_passphrase`
  (or the lab's offline helper) derives it; store the 64-hex form, not the cleartext.
- **`wpa_state=COMPLETED` is Layer 2 only.** No IP until DHCP runs. A wrong PSK fails the **4-way
  handshake** (`reason=15` / `WRONG_KEY`), not authentication.
- `wpa_cli status`, `iw dev`/`iw link`/`iw event`, and `journalctl -u wpa_supplicant` are your eyes —
  each failure mode has a distinct signature in them.
- For OSWP this is how you **validate a recovered key** against your own AP; defensively, a hand-written
  client config (pin the CA, no auto-join, no open networks) is what resists the attacks taught earlier.

## Further reading

- `wpa_supplicant.conf(5)` and the upstream example config, w1.fi.
  <https://w1.fi/cgit/hostap/plain/wpa_supplicant/wpa_supplicant.conf>
- `wpa_supplicant(8)`, `wpa_cli(8)`, `wpa_passphrase(8)` man pages.
- IEEE Std 802.11-2020 — Open-System authentication, association, the RSN 4-way handshake (§12), and
  Deauthentication/Disassociation reason codes (§9.4.1.7). <https://standards.ieee.org/standard/802_11-2020.html>
- IETF RFC 2898 — PBKDF2 (the PSK derivation function). <https://www.rfc-editor.org/rfc/rfc2898>
- IETF RFC 2131 — Dynamic Host Configuration Protocol (DHCP). <https://www.rfc-editor.org/rfc/rfc2131>
- `iw` documentation, Linux Wireless wiki. <https://wireless.wiki.kernel.org/en/users/documentation/iw>
- Arch Wiki — *wpa_supplicant* (concise, practical manual-connection guide).
  <https://wiki.archlinux.org/title/Wpa_supplicant>
- MITRE ATT&CK: Adversary-in-the-Middle (T1557). <https://attack.mitre.org/techniques/T1557/>
