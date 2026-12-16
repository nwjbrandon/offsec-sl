# Attacking WPA Enterprise

Course: PEN-210 (Wireless Network Attacks) · Module 11 · Level 200 (OSWP)

> Official description: *Discover vulnerabilities in Wi-Fi Protected Access (WPA) and learn how to
> exploit them to compromise wireless enterprise networks.*

Everything so far in this course has attacked **WPA/WPA2-Personal**: one pre-shared key for the whole
network, captured in a 4-way handshake (Modules 06-08) and cracked offline. Enterprise Wi-Fi throws
that model out. There is no shared passphrase. Instead every user authenticates individually against a
central server with **802.1X** and **EAP**, and the session keys are derived per-user from that
exchange. On paper this is the strong, grown-up way to run Wi-Fi.

In practice its security rests almost entirely on **one decision made on the client**: *does this
device verify the identity of the authentication server before it hands over a credential?* When the
answer is "no" — the overwhelmingly common misconfiguration — an attacker can stand up a look-alike
network and a look-alike authentication server, let a victim's device connect to it, and harvest the
inner **MSCHAPv2 challenge/response**. That material is then cracked **offline** to recover the user's
password, which on a corporate network is very often their Active Directory domain password.

This module explains the protocol internals (supplicant / authenticator / RADIUS, and the EAP method
family), shows exactly *why* weak server-certificate validation is the whole ballgame, and has you
recover a password from a captured MSCHAPv2 exchange **offline** against a tiny wordlist. The core lab
needs no radio: you run a local FreeRADIUS server in Docker to see enterprise auth work, then crack a
pre-captured credential from a file. Live rogue-RADIUS / evil-twin steps are clearly marked as
**isolated-lab-and-your-own-gear only**, and this module deliberately stops short of a turnkey
credential-phishing kit.

## Learning objectives

By the end of this module you should be able to:

1. **Describe the 802.1X model** — supplicant, authenticator, and RADIUS authentication server — and
   explain which protocol carries which part of the exchange (EAPOL vs RADIUS) and where the session
   keys come from.
2. **Compare the common EAP methods** (EAP-TLS, EAP-TTLS, PEAP) and state, for each, what protects the
   user credential and what the client must verify for that protection to hold.
3. **Explain why PEAP/EAP-TTLS with MSCHAPv2 is attackable** even though the tunnel is TLS: the attack
   is against the *client's trust decision*, not the cipher.
4. **Walk the MSCHAPv2 challenge/response** (RFC 2759) and explain precisely why it can be cracked
   offline — unsalted NT hash, known challenge, DES construction.
5. **Recover a password offline** from a captured MSCHAPv2 exchange using `asleap` and `hashcat`
   (mode 5500) against a wordlist, and **identify which client configuration is vulnerable**.
6. **Prescribe the defences** — EAP-TLS, mandatory server-certificate validation with CA and name
   pinning pushed by MDM/GPO, hardened RADIUS, and rogue-AP/RADIUS monitoring — and explain their
   limits.

## Background

### Personal vs Enterprise: what actually changes

| | WPA2-Personal (PSK) | WPA2-Enterprise (802.1X) |
|---|---|---|
| Credential | one passphrase, shared by all | per-user identity (cert or username+password) |
| Who checks it | the AP | a central **RADIUS** server |
| What an attacker harvests | the 4-way handshake → crack the **PSK** | the **EAP** exchange → crack a **user's password** |
| Where the PMK comes from | PBKDF2(passphrase, SSID) | the EAP method (the TLS **MSK**) |
| Data-plane crypto | CCMP/AES | CCMP/AES (identical) |

Note the last row: the over-the-air encryption of user data is the **same** CCMP/AES in both. Breaking
"WPA Enterprise" is therefore not about breaking AES or the 4-way handshake — those still happen, using
a Pairwise Master Key derived from the EAP result. It is about attacking the **authentication** that
feeds that key. The prize is also different and often more valuable: not a Wi-Fi password, but a
**user's corporate credential**.

### The 802.1X cast: three roles, two protocols

802.1X is *port-based network access control*. Until you authenticate, the AP will pass only one kind
of traffic: EAP. Three parties take part.

```
   SUPPLICANT                  AUTHENTICATOR                 AUTHENTICATION SERVER
   (your laptop/phone)         (the AP / WLC)                (RADIUS, e.g. FreeRADIUS,
        |                           |                         Microsoft NPS, Cisco ISE)
        |====== EAPOL over 802.11 ==|====== RADIUS over UDP ==|
        |                           |                         |
        |  EAP method runs END TO END between supplicant and RADIUS;            |
        |  the authenticator just relays EAP payloads between the two transports. |
```

- The **supplicant** is the client's 802.1X software (wpa_supplicant on Linux/Android, the native
  Windows/macOS/iOS supplicants).
- The **authenticator** is the AP (or wireless LAN controller). Crucially, it is mostly a **relay**:
  it unwraps EAP from EAPOL frames and rewraps it in RADIUS packets, and vice versa. It does not
  understand the inner EAP method and does not see the password.
- The **authentication server** is a **RADIUS** server that actually runs the EAP method, checks the
  credential against its user store (often Active Directory), and returns **Access-Accept** or
  **Access-Reject**. On accept it also ships the resulting key material (the MSK) back to the AP, which
  uses it as the PMK for the normal WPA2 4-way handshake.

The link between authenticator and RADIUS is itself protected by a **shared secret** (and ideally
RadSec/TLS). A weak shared secret is its own problem, discussed under mitigation.

### EAP: a framework, not a single method

**EAP** (Extensible Authentication Protocol, RFC 3748) is a container. The method that runs inside it
is negotiated. Three matter for Wi-Fi:

```
                         Does it use a server-side TLS cert?   What proves the user?        Credential exposed if
EAP method               (client must validate it)             (inner auth)                 client skips cert check
-----------------------  ------------------------------------  ---------------------------  ----------------------
EAP-TLS       (type 13)  YES  (mutual - client ALSO has cert)  the client's own cert        nothing (no password)
EAP-TTLS      (type 21)  YES  (server only)                    inner: PAP/CHAP/MSCHAPv2      the inner credential
PEAPv0        (type 25)  YES  (server only)                    inner: EAP-MSCHAPv2          MSCHAPv2 chal/response
```

The shape of EAP-TTLS and PEAP is the same and is the key idea:

1. **Outer phase (phase 1):** the supplicant and the RADIUS server build a **TLS tunnel**. The server
   presents an X.509 certificate. The outer EAP-Response/Identity is usually a throwaway
   (`anonymous`), so the real username is not sent in the clear.
2. **Inner phase (phase 2):** *inside* that tunnel, the user authenticates — for PEAP this is almost
   always **EAP-MSCHAPv2** (a username and a challenge/response derived from the password).

If the TLS tunnel is built to the *right* server, the inner MSCHAPv2 is safe from eavesdroppers.
Everything hinges on step 1: **did the client verify the certificate?**

### Why weak client certificate validation is the whole vulnerability

The server certificate is the only thing that binds the tunnel to the real authentication server. If
the supplicant:

- has **no CA certificate configured** to check the chain, or
- does not pin the expected **server name** (`subject_match` / `domain_suffix_match`), or
- lets the **user click "trust" / "connect anyway"** at a prompt,

then it will build the TLS tunnel to **any** server that answers — including an attacker's. Once the
tunnel is up, the supplicant dutifully runs inner MSCHAPv2 against the attacker's RADIUS, which simply
records the username, the challenge it issued, and the response the client returned.

```
   victim device (NO cert validation)        attacker: rogue AP "PEN210-CORP" + rogue RADIUS
        |                                               |
        | --- associates to look-alike SSID ----------> |
        | <== TLS tunnel to ATTACKER's cert =========>   |  client should refuse here, but doesn't
        | ====== inner EAP-MSCHAPv2 (user + response) => |  attacker LOGS username+challenge+response
        |                                               |  -> crack offline -> user's AD password
```

Nothing about CCMP, the 4-way handshake, or the TLS cipher suite was broken. The attacker exploited a
**trust decision** the client got wrong. This is why the fix is a client-side configuration problem
(and why EAP-TLS, which has no password to steal, sidesteps it entirely).

### MSCHAPv2: why the captured exchange cracks offline

MSCHAPv2 (RFC 2759) is a challenge/response built on the **NT hash** of the password. Given a username
and the password `P`:

```
   NTHash          = MD4( UTF-16LE(P) )                       # 16 bytes, UNSALTED
   ChallengeHash   = SHA1( PeerChallenge || AuthChallenge || Username )[0:8]   # 8 bytes
   NT-Response     = DES(k1, ChallengeHash) || DES(k2, ChallengeHash) || DES(k3, ChallengeHash)
                     where k1,k2,k3 come from NTHash padded to 21 bytes, split 7+7+7   # 24 bytes
```

Three properties make the captured `(ChallengeHash, NT-Response)` pair a gift to an offline attacker:

1. **The NT hash is unsalted.** `NTHash = MD4(password)` depends only on the password — no salt, no
   iteration count. Every candidate password maps to exactly one NT hash, so a wordlist attack is a
   straight dictionary lookup.
2. **The challenge is known.** It is right there in the captured exchange (and the rogue RADIUS chose
   it). So for any guessed password the attacker can recompute the whole NT-Response and compare it to
   the captured one. A match is the password. This is what `asleap` and `hashcat -m 5500` do.
3. **The DES construction is weak by design.** The 16-byte NT hash is padded to 21 bytes with
   **five zero bytes**, so the third DES key `k3` has only **2 bytes (16 bits) of real entropy**. That
   means the full 128-bit NT hash can be recovered by brute-forcing a single **DES-56** keyspace
   (historically ~24 hours on CloudCracker/`chapcrack`, trivial on modern hardware) — *even without a
   wordlist*. Recovering the NT hash is enough to authenticate (pass-the-hash) or to then crack the
   password. In short: the MSCHAPv2 construction reduces to DES-56, which has been considered broken
   for decades.

The practical takeaway for the lab: capture `(username, challenge, response)` once, then crack the
password offline. You never need to talk to the real network again.

### Where this sits in the course

You already know how to build a rogue AP (Module 10) and how to run an offline dictionary attack
(Modules 07-08). This module adds the enterprise authentication layer on top: the rogue AP now needs a
rogue **RADIUS** behind it (`hostapd-wpe`, `eaphammer`), and the thing you crack is an MSCHAPv2 pair
rather than a WPA handshake. Module 12 (captive portals) continues the theme of attacking the
authentication/onboarding layer rather than the cipher.

## Technique walkthroughs

The core techniques below are **offline** and reproducible. The lab ships a generator
(`lab/generate_enterprise_lab.py`, standard library only) that writes three artifacts describing a
network you own — an EAP-exchange capture, a rogue-RADIUS credential log, and a wordlist — plus a
pinned FreeRADIUS Docker setup for the understanding part. Read these as the methodology; the exact
exercises are in `lab/`.

### 1. See enterprise auth actually work (FreeRADIUS + a supplicant)

Stand up a RADIUS server locally so the three roles stop being abstract:

```bash
cd lab/freeradius
docker compose up            # freeradius/freeradius-server:3.2.3 in debug (-X) mode
```

Then play the supplicant with `eapol_test` (from the wpa_supplicant project). It performs a full
EAP exchange against the server and prints `SUCCESS` or `FAILURE`:

```bash
# first export the server's self-signed CA so a SECURE client can trust it:
docker cp pen210-radius:/etc/raddb/certs/ca.pem ./ca.pem
eapol_test -c eapol_test_secure.conf -a 127.0.0.1 -s testing123
# ... EAP-PEAP, phase2 MSCHAPV2 ... SUCCESS
```

Watch the FreeRADIUS `-X` output: you will see the outer identity (`anonymous`), the TLS tunnel set up,
the inner `Auth-Type = MSCHAP` succeed for `j.reyes`, and an `Access-Accept`. That is the whole 802.1X
story in one screen.

> If `eapol_test` is not packaged on your distro it is built from the hostap/wpa_supplicant source
> (`wpa_supplicant/` → `make eapol_test`). If you cannot build it, you can still confirm the server is
> alive with `radtest` (PAP only), and you can read the full EAP method negotiation from the provided
> `eap-exchange.pcap` in the next step — the cracking exercises do not depend on `eapol_test`.

### 2. Demonstrate the vulnerability: the client's trust decision

The two supplied supplicant profiles differ in exactly one thing — whether they validate the server
certificate:

```bash
# SECURE: ca_cert + domain_suffix_match pinned -> refuses an untrusted/rogue cert
eapol_test -c eapol_test_secure.conf   -a 127.0.0.1 -s testing123     # SUCCESS against the real server

# INSECURE: no ca_cert, no name check -> trusts ANY server that answers
eapol_test -c eapol_test_insecure.conf -a 127.0.0.1 -s testing123     # SUCCESS against ANYTHING
```

The insecure profile is the real-world "just click Connect" device. Conceptually, point that insecure
supplicant at a *different* RADIUS (a rogue one) and it still completes inner MSCHAPv2 and leaks the
response — because it never checked who it was talking to. The secure profile aborts the moment the
certificate fails to chain to `ca.pem` or the name does not match, **before any credential is sent**.
Identifying which configuration is exploitable is a lab success condition.

### 3. Read the outer EAP exchange from a capture

A passive sniff of 802.1X shows only the **outer** exchange — the inner MSCHAPv2 is inside TLS and
opaque. That is still enough to fingerprint the method and the outer identity:

```bash
tshark -r eap-exchange.pcap -T fields \
  -e frame.number -e eap.code -e eap.type -e eap.identity
```

```
1                       # EAPOL-Start
2   1   1               # EAP-Request/Identity   (code 1 = Request, type 1 = Identity)
3   2   1   anonymous   # EAP-Response/Identity  -> OUTER identity is "anonymous"
4   1   25              # EAP-Request  type 25   -> PEAP selected
5   2   25              # EAP-Response type 25   -> TLS ClientHello (tunnel begins)
...
10  3                   # EAP-Success
```

Reading this you can state: the method is **PEAP (EAP type 25)**, the outer identity is **anonymous**
(so the real username is hidden from a passive sniffer), and everything after the TLS tunnel opens is
encrypted — which is *why* the attack has to be an active rogue-RADIUS one, not passive sniffing.

### 4. Extract the MSCHAPv2 challenge/response (what a rogue RADIUS logs)

In a real evil-twin attack the inner credential is captured by *your own* RADIUS, not off the air.
`hostapd-wpe` writes a log line with everything needed to crack. The lab ships a simulated one,
`hostapd-wpe.log`:

```
    username:        j.reyes
    challenge:       0f:c1:89:cc:55:5f:76:bf
    response:        16:5d:8a:a3:35:84:b4:0a:5d:3c:89:6e:d3:8a:32:ec:c5:0a:11:bc:0f:9e:c0:99
    jtr NETNTLM:     j.reyes:$NETNTLM$0fc189cc555f76bf$165d8aa33584b40a5d3c896ed38a32ecc50a11bc0f9ec099
    hashcat NETNTLM: j.reyes::::165d8aa33584b40a5d3c896ed38a32ecc50a11bc0f9ec099:0fc189cc555f76bf
```

The 8-byte `challenge` is the MSCHAPv2 **ChallengeHash**; the 24-byte `response` is the **NT-Response**.
Those two values (plus the username) are all a cracker needs.

### 5. Crack the password offline

Two standard tools, same input, same answer. Point them at the **tiny** lab wordlist:

```bash
# asleap: the classic MSCHAPv2 dictionary cracker
asleap -C 0fc189cc555f76bf \
       -R 165d8aa33584b40a5d3c896ed38a32ecc50a11bc0f9ec099 \
       -W wordlist.txt
# ... password: Autumn#2024

# hashcat mode 5500 (NetNTLMv1 / MSCHAPv2): paste the "hashcat NETNTLM" line into hash.txt
hashcat -m 5500 hash.txt wordlist.txt
# ... :Autumn#2024
```

The recovered plaintext `Autumn#2024` is the lab flag. In the real world it would frequently be the
user's Active Directory password, usable far beyond the Wi-Fi. (For completeness: `hashcat -m 5500`
and `asleap` do a dictionary attack; the DES-56 NT-hash recovery discussed in Background is the
wordlist-free alternative when the password is not in any list.)

### 6. (Hardware + isolated-lab only, OPTIONAL) the live evil twin

> **Legal and safety gate.** Run this *only* against an access point, a RADIUS server, and a client
> device that you **own**, in an RF-isolated environment, as a controlled experiment on your own
> credentials. Capturing other people's EAP credentials is illegal. This module gives the method and
> the defensive reasoning; it does **not** provide a ready-to-run credential-phishing deployment.

The live equivalent of steps 2-4 is a rogue AP advertising the target SSID with a rogue RADIUS behind
it. Tools: **`hostapd-wpe`** (hostapd patched to log inner MSCHAPv2) or **`eaphammer`**. At a high
level you configure the same SSID, let the rogue RADIUS present *any* certificate, and wait for a
mis-configured client (one of yours) to associate and complete inner MSCHAPv2; the tool logs the
challenge/response exactly like the file in step 4, and you then crack it with step 5. The entire value
of running it is to *watch your secure-profile client refuse* and your insecure-profile client leak —
the same contrast you proved offline in step 2.

## Tools reference

Pin these versions for reproducibility.

| Tool | Version | Role | One-line example |
|------|---------|------|------------------|
| Python | 3.9+ (stdlib only) | generates the offline lab artifacts | `python3 generate_enterprise_lab.py` |
| Docker + Compose | 24.x | runs the pinned RADIUS server | `docker compose up` |
| FreeRADIUS | `3.2.3` (Docker image) | the lab authentication server | `radiusd -X` |
| eapol_test | wpa_supplicant `2.10` | drives a full EAP auth as a supplicant | `eapol_test -c prof.conf -a 127.0.0.1 -s testing123` |
| tshark / Wireshark | `4.2.x` | dissect the outer EAP exchange | `tshark -r eap-exchange.pcap -e eap.type` |
| asleap | `2.2` | MSCHAPv2 dictionary cracker | `asleap -C <chal> -R <resp> -W wordlist.txt` |
| hashcat | `6.2.6` | GPU cracker, mode 5500 = NetNTLMv1/MSCHAPv2 | `hashcat -m 5500 hash.txt wordlist.txt` |
| hostapd-wpe / eaphammer | current | *optional, isolated-lab* rogue RADIUS | logs inner MSCHAPv2 challenge/response |

Useful tshark display filters for EAP/EAPOL:

| Filter | Shows |
|--------|-------|
| `eapol` | all 802.1X EAPOL frames |
| `eap` | all EAP packets |
| `eap.type == 25` | PEAP |
| `eap.type == 13` | EAP-TLS |
| `eap.type == 21` | EAP-TTLS |
| `eap.identity` | the outer identity string |
| `eap.code == 3` | EAP-Success |

## Common pitfalls

- **Thinking you must break AES or the handshake.** You do not. Enterprise data crypto is the same
  CCMP as Personal. The attack target is the *authentication*, and the loot is a user credential.
- **Expecting to sniff the password off the air.** In PEAP/EAP-TTLS the inner MSCHAPv2 is inside TLS.
  A passive capture shows only the outer exchange. You need an **active rogue RADIUS** (that a
  mis-configured client trusts) to see the inner challenge/response — hence the file-based capture in
  the lab.
- **Confusing the outer and inner identity.** The outer `anonymous` is a decoy; the real username
  (`j.reyes`) appears only inside the tunnel / in the rogue-RADIUS log. Don't report `anonymous` as the
  account you cracked.
- **Wrong hashcat mode or field order.** MSCHAPv2 is `-m 5500`. The hostapd-wpe line is
  `user::::<NT-response>:<challenge>` — response first, 8-byte challenge last. Swapping them yields no
  crack.
- **Assuming EAP-TLS is "just PEAP with a cert."** EAP-TLS authenticates the *client* with its own
  certificate and sends **no password at all**, so there is nothing for a rogue RADIUS to harvest. It
  is a different (and far stronger) method, not a toggle.
- **Believing a strong password saves you.** It raises the dictionary-attack cost, but the DES-56 NT
  hash recovery is wordlist-independent, and a harvested NT hash can be used directly (pass-the-hash).
  The real fix is not letting the response be captured at all.

## Detection and mitigation

The root cause is a **client that will authenticate to an unverified server**. Fix that and the
entire rogue-RADIUS/evil-twin credential attack collapses. In rough order of strength:

**1. Prefer EAP-TLS (certificate-based, no passwords).** With EAP-TLS every client has its own X.509
certificate and there is **no password or MSCHAPv2 response to steal** — a rogue RADIUS gets nothing
crackable. It costs a certificate lifecycle (PKI, enrolment, revocation), which is exactly what MDM and
modern device management automate. This is the strategic fix.

**2. If you must use PEAP/EAP-TTLS-MSCHAPv2, make server-certificate validation mandatory and
non-optional.** On every client, centrally enforced (Windows GPO, macOS/iOS configuration profiles,
Android/Linux via MDM), configure:

- a specific **CA certificate** to trust — ideally a *private* CA used only for your RADIUS, not a
  public root (so an attacker cannot buy a cert a public root would vouch for);
- the exact expected **server name** (`domain_suffix_match` / `subject_match` on wpa_supplicant,
  "Connect to these servers" + "trusted root CA" on Windows);
- **"Do not prompt the user to authorize new servers or CAs"** — remove the human click entirely. A
  user who can click "trust" will, under a plausible-looking prompt.

**3. Harden RADIUS and the NAS link.** Use a **long, random, unique shared secret per AP**; prefer
**RadSec (RADIUS over TLS)** so the AP↔server link is encrypted and authenticated; enable
`require_message_authenticator` to resist RADIUS integrity attacks (e.g. Blast-RADIUS, CVE-2024-3596);
restrict which NAS IPs may talk to the server; and keep the RADIUS server and its CA patched. Store
credentials so that compromise of one does not unlock everything — and recognise that MSCHAPv2 forces
a reversibly-recoverable NT hash on the server, another reason to move to EAP-TLS.

**4. Reduce blast radius.** Treat harvested Wi-Fi credentials as full account credentials: enforce
**MFA** on anything reachable with them, and do not let the same password unlock Wi-Fi and everything
else. Rotate on suspicion.

**5. Detect the rogue AP / rogue RADIUS.** Even where clients are hardened, the attack is noisy:

- A **WIDS/WIPS** (e.g. Kismet, Module 14, or a vendor controller) flags a **second BSSID advertising
  your SSID**, especially with a different BSSID OUI, unexpected channel, or anomalous signal strength.
- Clients that correctly pin the cert will **log TLS/server-authentication failures** when they meet
  the rogue — a sudden burst of EAP server-cert failures across devices is a strong evil-twin signal.
- Monitor RADIUS: unexpected **Access-Reject** storms, auths from unknown NAS IPs, or (if you run a
  honeypot SSID) any auth attempt at all.
- **802.11w PMF** (Module 06) blunts the deauth flood commonly used to herd clients toward the twin;
  it does not fix the trust problem, but it removes one of the attacker's tools.

**Limits.** None of the monitoring *prevents* the credential theft from a single mis-configured device
in isolation; only correct client-side certificate validation (or EAP-TLS) does. Detection shortens
the time to response; prevention is a client-configuration discipline, deployed centrally, with no
user override.

MITRE ATT&CK mappings: rogue AP / evil twin as **Adversary-in-the-Middle (T1557)**; the look-alike AP
itself as **Rogue Wi-Fi Access Points / Hardware Additions**-style access; offline cracking of the
captured response as **Brute Force (T1110)**; reuse of the recovered credential as **Valid Accounts
(T1078)**.

## Key takeaways

- WPA-Enterprise replaces the shared PSK with per-user **802.1X/EAP** auth against a **RADIUS** server;
  the AP (authenticator) is just a relay, and the data-plane crypto is the same CCMP as Personal.
- The security of PEAP/EAP-TTLS-MSCHAPv2 depends entirely on the **client validating the server
  certificate**. Without that check, a **rogue RADIUS** harvests the inner MSCHAPv2 exchange.
- **MSCHAPv2 cracks offline** because the NT hash is **unsalted MD4**, the challenge is known, and the
  response reduces to **DES-56** — so a captured `(challenge, response)` yields the password (or the NT
  hash directly) with `asleap` or `hashcat -m 5500`.
- The attacker's prize is a **user credential**, frequently the victim's domain password — far more
  dangerous than a Wi-Fi passphrase.
- The real fix is **EAP-TLS** (no password to steal) or, failing that, **mandatory, user-override-free
  server-certificate validation with CA and name pinning**, pushed centrally. Rogue-AP/RADIUS
  monitoring and RADIUS hardening reduce risk but do not replace it.

## Further reading

- RFC 3748 — *Extensible Authentication Protocol (EAP)*. <https://www.rfc-editor.org/rfc/rfc3748>
- RFC 2759 — *Microsoft PPP CHAP Extensions, Version 2 (MS-CHAPv2)*. <https://www.rfc-editor.org/rfc/rfc2759>
- RFC 5216 — *The EAP-TLS Authentication Protocol*. <https://www.rfc-editor.org/rfc/rfc5216>
- RFC 2865 — *RADIUS*. <https://www.rfc-editor.org/rfc/rfc2865>
- IEEE Std 802.1X-2020 — Port-Based Network Access Control.
  <https://standards.ieee.org/standard/802_1X-2020.html>
- Moxie Marlinspike & David Hulton, *Divide and Conquer: Cracking MS-CHAPv2* (Defcon 20, 2012) — the
  DES-56 reduction behind `chapcrack`/CloudCracker. <https://www.cloudcracker.com/blog/2012/07/29/cracking-ms-chap-v2/>
- FreeRADIUS documentation — EAP, PEAP, certificate configuration. <https://freeradius.org/documentation/>
- hostapd-wpe and eaphammer project documentation (rogue-RADIUS tooling, for authorised testing).
- hashcat wiki — example hashes, mode 5500 (NetNTLMv1 / MSCHAPv2). <https://hashcat.net/wiki/doku.php?id=example_hashes>
- CVE-2024-3596 — *Blast-RADIUS* (RADIUS/UDP Message-Authenticator attack). <https://www.blastradius.fail/>
- MITRE ATT&CK: Adversary-in-the-Middle (T1557), Brute Force (T1110), Valid Accounts (T1078).
  <https://attack.mitre.org/techniques/T1557/>
