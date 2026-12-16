#!/usr/bin/env python3
"""
generate_handshake.py - build a small, SYNTHETIC WPA2-PSK capture for offline study.

Writes a pcapng containing a complete, cryptographically VALID WPA2-Personal
(CCMP/AES, RSN) 4-way handshake for a lab network you "own", so you can practise
the whole crack workflow (hcxpcapngtool -> .22000 -> hashcat / aircrack-ng)
WITHOUT any wireless hardware, monitor mode, deauthentication, or capturing
anyone's real traffic.

Everything here is fabricated locally and offline:
  - All MAC addresses are in the locally-administered 02:00:5e:... space.
  - The SSID is a lab name and the PSK is known (see below).
  - No real network is contacted; the script only computes crypto and writes a file.

The handshake is real crypto, not random bytes: the per-frame Key MIC is computed
with the KCK derived from the passphrase, exactly as a station would, so
aircrack-ng and hashcat can verify a candidate passphrase against it.

    SSID       : PEN210-HANDSHAKE
    Passphrase : sunflower2026   (this is the "flag" you recover; it IS in wordlist.txt)
    AP (BSSID) : 02:00:5e:08:ac:01   (your access point)   channel 6
    STA        : 02:00:5e:08:ac:02   (your client)

No third-party dependency: standard library only (struct, hmac, hashlib).
Pinned toolchain for solving the lab: hcxtools 6.3.x (hcxpcapngtool),
hashcat 6.2.6, aircrack-ng 1.7.

Usage:
    python3 generate_handshake.py                    # writes wpa2-handshake.pcapng
    python3 generate_handshake.py out.pcapng         # custom output path
"""
import sys, struct, hmac, hashlib

# ---- Lab identities (all fabricated, locally administered) -------------------
SSID       = b"PEN210-HANDSHAKE"
PASSPHRASE = b"sunflower2026"
AP         = "02:00:5e:08:ac:01"   # the access point you own  (channel 6)
STA        = "02:00:5e:08:ac:02"   # a client station you own

# Fixed nonces so the capture is byte-for-byte reproducible for every learner.
ANONCE = bytes.fromhex("aa" * 32)  # chosen by the AP  (message 1)
SNONCE = bytes.fromhex("bb" * 32)  # chosen by the STA (message 2)

# Key MIC lives at this byte offset inside the 802.1X EAPOL-Key body:
#   EAPOL hdr(4) + descType(1)+keyInfo(2)+keyLen(2)+replay(8)+nonce(32)
#                + keyIV(16)+keyRSC(8)+keyID(8) = 4 + 77 = 81
MIC_OFF = 81


def mac2b(m):
    return bytes.fromhex(m.replace(":", ""))


def prf512(pmk, A, B):
    """IEEE 802.11 PRF-512: expand the PMK into 64 bytes of key material."""
    R = b""
    i = 0
    while len(R) < 64:
        R += hmac.new(pmk, A + b"\x00" + B + bytes([i]), hashlib.sha1).digest()
        i += 1
    return R[:64]


def derive_ptk(pmk, aa, spa, anonce, snonce):
    """PTK = PRF-512(PMK, "Pairwise key expansion", min||max of MACs and nonces)."""
    B = min(aa, spa) + max(aa, spa) + min(anonce, snonce) + max(anonce, snonce)
    return prf512(pmk, b"Pairwise key expansion", B)


def build_eapol(key_info, nonce, replay, kck=None, key_data=b""):
    """Assemble one 802.1X EAPOL-Key frame; if kck is given, fill in the MIC."""
    desc = bytearray()
    desc += bytes([0x02])                   # descriptor type = RSN (WPA2)
    desc += struct.pack(">H", key_info)     # key information bitfield
    desc += struct.pack(">H", 16)           # key length (CCMP pairwise = 16)
    desc += struct.pack(">Q", replay)       # replay counter
    desc += nonce                           # 32-byte key nonce
    desc += b"\x00" * 16                     # EAPOL key IV
    desc += b"\x00" * 8                      # key RSC
    desc += b"\x00" * 8                      # reserved / key id
    desc += b"\x00" * 16                     # key MIC (placeholder, filled below)
    desc += struct.pack(">H", len(key_data))
    desc += key_data
    hdr = bytes([0x02, 0x03]) + struct.pack(">H", len(desc))  # ver 2, type EAPOL-Key
    frame = hdr + bytes(desc)
    if kck is not None:
        # WPA2/CCMP key descriptor version 2 => MIC = HMAC-SHA1(KCK, frame)[:16]
        mic = hmac.new(kck, frame, hashlib.sha1).digest()[:16]
        frame = frame[:MIC_OFF] + mic + frame[MIC_OFF + 16:]
    return frame


def rsn_ie():
    """RSN information element body (tag 0x30): WPA2, CCMP, AKM = PSK."""
    return (b"\x01\x00"                       # RSN version 1
            b"\x00\x0f\xac\x04"               # group cipher suite: CCMP
            b"\x01\x00\x00\x0f\xac\x04"       # 1 pairwise cipher: CCMP
            b"\x01\x00\x00\x0f\xac\x02"       # 1 AKM suite: PSK
            b"\x00\x00")                      # RSN capabilities


# ---- 802.11 frame builders (raw bytes, little-endian on the wire) ------------

def elt(tag, body):
    return bytes([tag, len(body)]) + body


def mgmt_hdr(subtype, a1, a2, a3, seq):
    fc = bytes([0x00 | (subtype << 4), 0x00])      # type 0 = management
    return (fc + b"\x00\x00" + mac2b(a1) + mac2b(a2) + mac2b(a3)
            + struct.pack("<H", seq << 4))


def data_hdr(to_ds, seq):
    if to_ds:                                       # STA -> AP
        fc = bytes([0x08, 0x01])
        a1, a2, a3 = AP, STA, AP
    else:                                           # AP -> STA
        fc = bytes([0x08, 0x02])
        a1, a2, a3 = STA, AP, AP
    return (fc + b"\x00\x00" + mac2b(a1) + mac2b(a2) + mac2b(a3)
            + struct.pack("<H", seq << 4))


LLC_SNAP_EAPOL = b"\xaa\xaa\x03\x00\x00\x00\x88\x8e"   # EAPOL ethertype 0x888E


def beacon(seq):
    hdr = mgmt_hdr(8, "ff:ff:ff:ff:ff:ff", AP, AP, seq)
    fixed = struct.pack("<Q", 0) + struct.pack("<H", 100) + struct.pack("<H", 0x0411)
    tags = (elt(0x00, SSID)
            + elt(0x01, b"\x82\x84\x8b\x96\x0c\x12\x18\x24")
            + elt(0x03, b"\x06")
            + elt(0x30, rsn_ie()))
    return hdr + fixed + tags


def auth(from_ap, seq, authseq):
    (a1, a2, a3) = (STA, AP, AP) if from_ap else (AP, STA, AP)
    hdr = mgmt_hdr(11, a1, a2, a3, seq)
    body = struct.pack("<HHH", 0, authseq, 0)       # open system, status 0
    return hdr + body


def assoc_req(seq):
    hdr = mgmt_hdr(0, AP, STA, AP, seq)
    body = struct.pack("<HH", 0x0411, 10)           # cap info, listen interval
    body += elt(0x00, SSID) + elt(0x01, b"\x82\x84\x8b\x96") + elt(0x30, rsn_ie())
    return hdr + body


def assoc_resp(seq):
    hdr = mgmt_hdr(1, STA, AP, AP, seq)
    body = struct.pack("<HHH", 0x0411, 0, 0xc001)   # cap, status 0, AID
    body += elt(0x01, b"\x82\x84\x8b\x96")
    return hdr + body


def eapol_frame(to_ds, seq, eapol_bytes):
    return data_hdr(to_ds, seq) + LLC_SNAP_EAPOL + eapol_bytes


# ---- pcapng container (radiotap link type 127) ------------------------------

RADIOTAP = b"\x00\x00\x08\x00\x00\x00\x00\x00"   # version 0, len 8, no present fields


def pad4(b):
    return b + b"\x00" * ((4 - len(b) % 4) % 4)


def shb():
    body = struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)
    total = 12 + len(body)
    return struct.pack("<II", 0x0A0D0D0A, total) + body + struct.pack("<I", total)


def idb():
    body = struct.pack("<HHI", 127, 0, 0x40000)      # linktype 127 (radiotap)
    total = 12 + len(body)
    return struct.pack("<II", 0x00000001, total) + body + struct.pack("<I", total)


def epb(frame, ts_us):
    data = RADIOTAP + frame
    cap = len(data)
    padded = pad4(data)
    body = struct.pack("<IIIII", 0, ts_us >> 32, ts_us & 0xFFFFFFFF, cap, cap) + padded
    total = 12 + len(body)
    return struct.pack("<II", 0x00000006, total) + body + struct.pack("<I", total)


def build_frames():
    aa, spa = mac2b(AP), mac2b(STA)
    pmk = hashlib.pbkdf2_hmac("sha1", PASSPHRASE, SSID, 4096, 32)
    kck = derive_ptk(pmk, aa, spa, ANONCE, SNONCE)[:16]

    frames = []
    frames += [beacon(10), beacon(11)]
    frames += [auth(False, 1, 1), auth(True, 12, 2)]
    frames += [assoc_req(2), assoc_resp(13)]

    # The 4-way handshake (key_info: M1=0x008a M2=0x010a M3=0x13ca M4=0x030a).
    m1 = build_eapol(0x008a, ANONCE, replay=1)                                   # AP->STA
    m2 = build_eapol(0x010a, SNONCE, replay=1, kck=kck)                          # STA->AP (MIC)
    m3 = build_eapol(0x13ca, ANONCE, replay=2, kck=kck, key_data=b"\x00" * 22)   # AP->STA (MIC)
    m4 = build_eapol(0x030a, b"\x00" * 32, replay=2, kck=kck)                    # STA->AP (MIC)
    frames.append(eapol_frame(False, 3, m1))
    frames.append(eapol_frame(True, 14, m2))
    frames.append(eapol_frame(False, 4, m3))
    frames.append(eapol_frame(True, 15, m4))
    return frames, pmk, kck


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else "wpa2-handshake.pcapng"
    frames, pmk, kck = build_frames()
    blob = shb() + idb()
    ts = 1_700_000_000_000_000                      # fixed base (microseconds)
    for i, f in enumerate(frames):
        blob += epb(f, ts + i * 50_000)
    with open(out, "wb") as fh:
        fh.write(blob)
    print(f"[+] wrote {len(frames)} frames to {out}")
    print(f"[+] SSID = {SSID.decode()}   (PSK is known to the lab author)")
    print(f"[+] PMK  = {pmk.hex()}")
    print(f"[+] KCK  = {kck.hex()}")


if __name__ == "__main__":
    main()
