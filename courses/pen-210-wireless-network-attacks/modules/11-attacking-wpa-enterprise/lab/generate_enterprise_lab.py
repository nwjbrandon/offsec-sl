#!/usr/bin/env python3
"""
generate_enterprise_lab.py - build the OFFLINE WPA2-Enterprise study artifacts.

This writes three files describing a WPA2-Enterprise (802.1X / PEAP-MSCHAPv2)
network you "own", so you can practise the whole credential-cracking workflow
WITHOUT any wireless hardware, without a real RADIUS server, and without
touching anyone else's traffic:

  1. eap-exchange.pcap    - the *outer* 802.1X/EAP negotiation (Ethernet/EAPOL,
                            EtherType 0x888e). Shows the anonymous outer identity
                            and the negotiated EAP method (PEAP, type 25). The
                            inner MSCHAPv2 is NOT here - it rides inside the TLS
                            tunnel, which is the whole point of the module.
  2. hostapd-wpe.log      - what a *rogue RADIUS* server (hostapd-wpe / eaphammer)
                            logs when a weakly-configured client completes inner
                            MSCHAPv2 against it: the username, the 8-byte
                            MSCHAPv2 challenge, and the 24-byte NT response, plus
                            ready-made asleap and hashcat (-m 5500) lines.
  3. wordlist.txt         - a tiny wordlist that contains the lab password.

Everything is fabricated locally and offline:
  - MACs are locally-administered (02:00:5e:...).
  - SSID is a lab name (PEN210-CORP); the identity/password are invented.
  - No network is contacted; the script only computes crypto and writes files.

The MSCHAPv2 challenge/response is REAL crypto, not random bytes: the NT response
is computed from the password exactly as RFC 2759 specifies (NT hash = MD4 of the
UTF-16LE password; ChallengeHash = SHA1(PeerChallenge || AuthChallenge ||
Username)[:8]; NT-Response = DES over the ChallengeHash with the 21-byte-padded NT
hash). That means asleap and hashcat can verify a candidate password against it.
The implementation is validated against the RFC 2759 test vectors at import time.

Pinned toolchain for solving the lab: Python 3.9+ (standard library only),
hashcat 6.2.6 (mode 5500), asleap 2.2, tshark/Wireshark 4.2.x, and (understanding
part only) the freeradius/freeradius-server:3.2.3 Docker image.

    SSID            : PEN210-CORP          (WPA2-Enterprise, 802.1X)
    EAP method      : PEAPv0 / EAP-MSCHAPv2
    Outer identity  : anonymous            (sent in the clear)
    Inner username  : j.reyes              (sent only inside the TLS tunnel)
    Password (FLAG) : recover this by cracking the capture

Usage:
    python3 generate_enterprise_lab.py           # writes all three files here
"""
import struct, hashlib, os

# ============================================================================
# Lab identities (all fabricated, locally administered)
# ============================================================================
SSID          = b"PEN210-CORP"
OUTER_ID      = "anonymous"
INNER_USER    = "j.reyes"
PASSWORD      = "Autumn#2024"      # the FLAG the learner recovers by cracking
AUTHENTICATOR = "02:00:5e:21:ac:01"  # AP / 802.1X authenticator
SUPPLICANT    = "02:00:5e:21:ac:02"  # the client (supplicant)
PAE_GROUP     = "01:80:c2:00:00:03"  # 802.1X PAE group address

# Fixed challenges so the capture is byte-for-byte reproducible for everyone.
AUTH_CHALLENGE = bytes.fromhex("61ba3d2f5c7e1908d4c2b7a60f3e1c25")  # from server
PEER_CHALLENGE = bytes.fromhex("1f2e3d4c5b6a79880f1e2d3c4b5a6978")  # from client

# ============================================================================
# Pure-Python MD4 (removed from hashlib in recent builds; keep it local)
# ============================================================================
def _lrot(x, n): return ((x << n) | (x >> (32 - n))) & 0xffffffff

def md4(msg: bytes) -> bytes:
    a, b, c, d = 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476
    ml = len(msg) * 8
    msg = msg + b'\x80'
    while len(msg) % 64 != 56:
        msg += b'\x00'
    msg += struct.pack('<Q', ml)
    for off in range(0, len(msg), 64):
        X = list(struct.unpack('<16I', msg[off:off + 64]))
        aa, bb, cc, dd = a, b, c, d
        F = lambda x, y, z: (x & y) | (~x & z)
        G = lambda x, y, z: (x & y) | (x & z) | (y & z)
        H = lambda x, y, z: x ^ y ^ z
        for i in (0, 4, 8, 12):
            a = _lrot((a + F(b, c, d) + X[i]) & 0xffffffff, 3)
            d = _lrot((d + F(a, b, c) + X[i + 1]) & 0xffffffff, 7)
            c = _lrot((c + F(d, a, b) + X[i + 2]) & 0xffffffff, 11)
            b = _lrot((b + F(c, d, a) + X[i + 3]) & 0xffffffff, 19)
        for i in (0, 1, 2, 3):
            a = _lrot((a + G(b, c, d) + X[i] + 0x5a827999) & 0xffffffff, 3)
            d = _lrot((d + G(a, b, c) + X[i + 4] + 0x5a827999) & 0xffffffff, 5)
            c = _lrot((c + G(d, a, b) + X[i + 8] + 0x5a827999) & 0xffffffff, 9)
            b = _lrot((b + G(c, d, a) + X[i + 12] + 0x5a827999) & 0xffffffff, 13)
        for i in (0, 2, 1, 3):
            a = _lrot((a + H(b, c, d) + X[i] + 0x6ed9eba1) & 0xffffffff, 3)
            d = _lrot((d + H(a, b, c) + X[i + 8] + 0x6ed9eba1) & 0xffffffff, 9)
            c = _lrot((c + H(d, a, b) + X[i + 4] + 0x6ed9eba1) & 0xffffffff, 11)
            b = _lrot((b + H(c, d, a) + X[i + 12] + 0x6ed9eba1) & 0xffffffff, 15)
        a = (a + aa) & 0xffffffff; b = (b + bb) & 0xffffffff
        c = (c + cc) & 0xffffffff; d = (d + dd) & 0xffffffff
    return struct.pack('<4I', a, b, c, d)

# ============================================================================
# Pure-Python DES (single 64-bit block, ECB) - for the NT challenge-response
# ============================================================================
_IP = [58,50,42,34,26,18,10,2,60,52,44,36,28,20,12,4,62,54,46,38,30,22,14,6,64,56,48,40,32,24,16,8,
       57,49,41,33,25,17,9,1,59,51,43,35,27,19,11,3,61,53,45,37,29,21,13,5,63,55,47,39,31,23,15,7]
_FP = [40,8,48,16,56,24,64,32,39,7,47,15,55,23,63,31,38,6,46,14,54,22,62,30,37,5,45,13,53,21,61,29,
       36,4,44,12,52,20,60,28,35,3,43,11,51,19,59,27,34,2,42,10,50,18,58,26,33,1,41,9,49,17,57,25]
_E  = [32,1,2,3,4,5,4,5,6,7,8,9,8,9,10,11,12,13,12,13,14,15,16,17,16,17,18,19,20,21,20,21,
       22,23,24,25,24,25,26,27,28,29,28,29,30,31,32,1]
_P  = [16,7,20,21,29,12,28,17,1,15,23,26,5,18,31,10,2,8,24,14,32,27,3,9,19,13,30,6,22,11,4,25]
_PC1 = [57,49,41,33,25,17,9,1,58,50,42,34,26,18,10,2,59,51,43,35,27,19,11,3,60,52,44,36,
        63,55,47,39,31,23,15,7,62,54,46,38,30,22,14,6,61,53,45,37,29,21,13,5,28,20,12,4]
_PC2 = [14,17,11,24,1,5,3,28,15,6,21,10,23,19,12,4,26,8,16,7,27,20,13,2,
        41,52,31,37,47,55,30,40,51,45,33,48,44,49,39,56,34,53,46,42,50,36,29,32]
_SHIFT = [1,1,2,2,2,2,2,2,1,2,2,2,2,2,2,1]
_SBOX = [
 [14,4,13,1,2,15,11,8,3,10,6,12,5,9,0,7,0,15,7,4,14,2,13,1,10,6,12,11,9,5,3,8,4,1,14,8,13,6,2,11,15,12,9,7,3,10,5,0,15,12,8,2,4,9,1,7,5,11,3,14,10,0,6,13],
 [15,1,8,14,6,11,3,4,9,7,2,13,12,0,5,10,3,13,4,7,15,2,8,14,12,0,1,10,6,9,11,5,0,14,7,11,10,4,13,1,5,8,12,6,9,3,2,15,13,8,10,1,3,15,4,2,11,6,7,12,0,5,14,9],
 [10,0,9,14,6,3,15,5,1,13,12,7,11,4,2,8,13,7,0,9,3,4,6,10,2,8,5,14,12,11,15,1,13,6,4,9,8,15,3,0,11,1,2,12,5,10,14,7,1,10,13,0,6,9,8,7,4,15,14,3,11,5,2,12],
 [7,13,14,3,0,6,9,10,1,2,8,5,11,12,4,15,13,8,11,5,6,15,0,3,4,7,2,12,1,10,14,9,10,6,9,0,12,11,7,13,15,1,3,14,5,2,8,4,3,15,0,6,10,1,13,8,9,4,5,11,12,7,2,14],
 [2,12,4,1,7,10,11,6,8,5,3,15,13,0,14,9,14,11,2,12,4,7,13,1,5,0,15,10,3,9,8,6,4,2,1,11,10,13,7,8,15,9,12,5,6,3,0,14,11,8,12,7,1,14,2,13,6,15,0,9,10,4,5,3],
 [12,1,10,15,9,2,6,8,0,13,3,4,14,7,5,11,10,15,4,2,7,12,9,5,6,1,13,14,0,11,3,8,9,14,15,5,2,8,12,3,7,0,4,10,1,13,11,6,4,3,2,12,9,5,15,10,11,14,1,7,6,0,8,13],
 [4,11,2,14,15,0,8,13,3,12,9,7,5,10,6,1,13,0,11,7,4,9,1,10,14,3,5,12,2,15,8,6,1,4,11,13,12,3,7,14,10,15,6,8,0,5,9,2,6,11,13,8,1,4,10,7,9,5,0,15,14,2,3,12],
 [13,2,8,4,6,15,11,1,10,9,3,14,5,0,12,7,1,15,13,8,10,3,7,4,12,5,6,11,0,14,9,2,7,11,4,1,9,12,14,2,0,6,10,13,15,3,5,8,2,1,14,7,4,10,8,13,15,12,9,0,3,5,6,11]]

def _bits(data):
    out = []
    for by in data:
        for i in range(7, -1, -1):
            out.append((by >> i) & 1)
    return out

def _frombits(b):
    out = bytearray()
    for i in range(0, len(b), 8):
        v = 0
        for j in range(8):
            v = (v << 1) | b[i + j]
        out.append(v)
    return bytes(out)

def _perm(block, table):
    return [block[i - 1] for i in table]

def _des_keys(key8):
    k = _perm(_bits(key8), _PC1)
    C, D, ks = k[:28], k[28:], []
    for r in range(16):
        C = C[_SHIFT[r]:] + C[:_SHIFT[r]]
        D = D[_SHIFT[r]:] + D[:_SHIFT[r]]
        ks.append(_perm(C + D, _PC2))
    return ks

def des_encrypt(key8, block8):
    ks = _des_keys(key8)
    b = _perm(_bits(block8), _IP)
    L, R = b[:32], b[32:]
    for r in range(16):
        er = _perm(R, _E)
        x = [er[i] ^ ks[r][i] for i in range(48)]
        out = []
        for s in range(8):
            ch = x[s * 6:s * 6 + 6]
            row = (ch[0] << 1) | ch[5]
            col = (ch[1] << 3) | (ch[2] << 2) | (ch[3] << 1) | ch[4]
            val = _SBOX[s][row * 16 + col]
            for i in range(3, -1, -1):
                out.append((val >> i) & 1)
        f = _perm(out, _P)
        L, R = R, [L[i] ^ f[i] for i in range(32)]
    return _frombits(_perm(R + L, _FP))

# ============================================================================
# MSCHAPv2 primitives (RFC 2759)
# ============================================================================
def nt_hash(password):
    return md4(password.encode('utf-16-le'))

def challenge_hash(peer_challenge, auth_challenge, username):
    return hashlib.sha1(peer_challenge + auth_challenge + username.encode()).digest()[:8]

def str_to_key(s7):
    b = s7
    k = [b[0] >> 1,
         ((b[0] & 0x01) << 6) | (b[1] >> 2),
         ((b[1] & 0x03) << 5) | (b[2] >> 3),
         ((b[2] & 0x07) << 4) | (b[3] >> 4),
         ((b[3] & 0x0f) << 3) | (b[4] >> 5),
         ((b[4] & 0x1f) << 2) | (b[5] >> 6),
         ((b[5] & 0x3f) << 1) | (b[6] >> 7),
         b[6] & 0x7f]
    return bytes((x << 1) & 0xff for x in k)

def nt_response(challenge8, nthash16):
    z = nthash16 + b'\x00' * (21 - len(nthash16))
    return b''.join(des_encrypt(str_to_key(z[i * 7:i * 7 + 7]), challenge8) for i in range(3))

# ---- Self-test against RFC 2759 so we never ship broken crypto -------------
assert nt_hash("clientPass").hex() == "44ebba8d5312b8d611474411f56989ae"
_ch = challenge_hash(bytes.fromhex("21402324255E262A28295F2B3A337C7E"),
                     bytes.fromhex("5B5D7C7D7B3F2F3E3C2C602132262628"), "User")
assert _ch.hex() == "d02e4386bce91226"
assert nt_response(_ch, nt_hash("clientPass")).hex() == \
    "82309ecd8d708b5ea08faa3981cd83544233114a3d85d6df"

# ============================================================================
# pcap writer (DLT_EN10MB) for the outer 802.1X/EAP exchange
# ============================================================================
def mac2b(m):
    return bytes.fromhex(m.replace(":", ""))

def eapol(ptype, body=b""):
    # version 1 (802.1X-2001), packet type, body length
    return struct.pack("!BBH", 1, ptype, len(body)) + body

def eap(code, ident, etype=None, data=b""):
    body = (struct.pack("!B", etype) + data) if etype is not None else data
    length = 4 + len(body)
    return struct.pack("!BBH", code, ident, length) + body

def eth_eapol(src, dst, eapol_body):
    return mac2b(dst) + mac2b(src) + b"\x88\x8e" + eapol_body

def build_pcap(path, frames):
    with open(path, "wb") as f:
        # global header: magic, ver 2.4, tz 0, sigfigs 0, snaplen, DLT_EN10MB=1
        f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        ts = 1700000000
        for i, frm in enumerate(frames):
            f.write(struct.pack("<IIII", ts, i * 1000, len(frm), len(frm)))
            f.write(frm)

def make_eap_pcap(path):
    A, S, G = AUTHENTICATOR, SUPPLICANT, PAE_GROUP
    # a short, clearly-opaque "TLS record" stand-in for tunnelled bytes
    def tls(flags, payload):  # PEAP EAP-TLS style: flags byte then TLS data
        return eap(0, 0, 25, b"")  # placeholder, overwritten below
    frames = []
    # 1 EAPOL-Start (supplicant -> PAE group)
    frames.append(eth_eapol(S, G, eapol(1)))
    # 2 EAP-Request/Identity
    frames.append(eth_eapol(A, S, eapol(0, eap(1, 1, 1))))
    # 3 EAP-Response/Identity = OUTER identity "anonymous"
    frames.append(eth_eapol(S, A, eapol(0, eap(2, 1, 1, OUTER_ID.encode()))))
    # 4 EAP-Request = PEAP start (type 25, flags Start=0x20)
    frames.append(eth_eapol(A, S, eapol(0, eap(1, 2, 25, b"\x20"))))
    # 5 EAP-Response PEAP: TLS ClientHello (flags 0x00 + opaque TLS record)
    client_hello = bytes.fromhex("160301003a") + b"\x01" + b"\x00" * 0x36
    frames.append(eth_eapol(S, A, eapol(0, eap(2, 2, 25, b"\x00" + client_hello))))
    # 6 EAP-Request PEAP: ServerHello + Certificate (opaque, flagged length)
    server_hello = bytes.fromhex("1603010042") + b"\x02" + b"\x00" * 0x3e
    frames.append(eth_eapol(A, S, eapol(0, eap(1, 3, 25, b"\x80" + struct.pack("!I", len(server_hello)) + server_hello))))
    # 7 EAP-Response PEAP: client finishes TLS (opaque) - inner MSCHAPv2 starts here, ENCRYPTED
    frames.append(eth_eapol(S, A, eapol(0, eap(2, 3, 25, b"\x00" + bytes.fromhex("1403010001011603010028") + b"\x00" * 0x28))))
    # 8 EAP-Request PEAP: tunnelled application data (opaque) - inner challenge rides here
    frames.append(eth_eapol(A, S, eapol(0, eap(1, 4, 25, b"\x00" + bytes.fromhex("170301003c") + b"\x00" * 0x3c))))
    # 9 EAP-Response PEAP: tunnelled application data (opaque) - inner response rides here
    frames.append(eth_eapol(S, A, eapol(0, eap(2, 4, 25, b"\x00" + bytes.fromhex("170301003c") + b"\x00" * 0x3c))))
    # 10 EAP-Success
    frames.append(eth_eapol(A, S, eapol(0, eap(3, 4))))
    build_pcap(path, frames)
    return len(frames)

# ============================================================================
# Emit the three artifacts
# ============================================================================
def main():
    here = os.path.dirname(os.path.abspath(__file__))

    nth = nt_hash(PASSWORD)
    chash = challenge_hash(PEER_CHALLENGE, AUTH_CHALLENGE, INNER_USER)
    resp = nt_response(chash, nth)

    # 1) EAP exchange pcap
    n = make_eap_pcap(os.path.join(here, "eap-exchange.pcap"))

    # 2) rogue-RADIUS style credential log
    log_path = os.path.join(here, "hostapd-wpe.log")
    with open(log_path, "w") as f:
        f.write(
            "# ------------------------------------------------------------------\n"
            "# SIMULATED rogue-RADIUS credential log (hostapd-wpe / eaphammer style)\n"
            "# Produced OFFLINE by generate_enterprise_lab.py - no network was used.\n"
            "# This is what a rogue AP + rogue RADIUS records when a client with\n"
            "# WEAK server-certificate validation completes inner EAP-MSCHAPv2.\n"
            "# ------------------------------------------------------------------\n"
            f"mschapv2: Fri Nov 15 09:21:13 2024\n"
            f"    username:      {INNER_USER}\n"
            f"    challenge:     {':'.join('%02x' % b for b in chash)}\n"
            f"    response:      {':'.join('%02x' % b for b in resp)}\n"
            f"    jtr NETNTLM:   {INNER_USER}:$NETNTLM${chash.hex()}${resp.hex()}\n"
            f"    hashcat NETNTLM: {INNER_USER}::::{resp.hex()}:{chash.hex()}\n"
        )

    # 3) tiny wordlist (decoys + the real password)
    wl_path = os.path.join(here, "wordlist.txt")
    words = ["Password1", "Summer2024", "Winter2023!", "Company123",
             "Autumn#2023", "Spring2024!", PASSWORD, "Autumn2024",
             "P@ssw0rd!", "Welcome1", "Corp#2024", "autumn#2024"]
    with open(wl_path, "w") as f:
        f.write("\n".join(words) + "\n")

    print(f"[+] wrote eap-exchange.pcap ({n} frames)")
    print(f"[+] wrote hostapd-wpe.log  (user={INNER_USER})")
    print(f"[+] wrote wordlist.txt     ({len(words)} candidates)")
    print(f"[i] (solution, do not peek) NT hash   = {nth.hex()}")
    print(f"[i] (solution, do not peek) challenge = {chash.hex()}")
    print(f"[i] (solution, do not peek) response  = {resp.hex()}")
    print(f"[i] (solution, do not peek) hashcat   = {INNER_USER}::::{resp.hex()}:{chash.hex()}")
    print(f"[i] (solution, do not peek) password  = {PASSWORD}")


if __name__ == "__main__":
    main()
