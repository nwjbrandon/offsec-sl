#!/usr/bin/env python3
"""
generate_pmkid.py - build a small, SYNTHETIC WPA2 PMKID capture for offline study.

Writes a pcapng containing a single EAPOL message 1 that carries a valid
RSN PMKID KDE for a lab network you "own". This is the "clientless" /
PMKID attack surface: the AP volunteers a PMKID in the first handshake
message, and that one value is enough to mount an offline dictionary attack
against the PSK -- no 4-way handshake and no connected client required.

Everything here is fabricated locally and offline:
  - All MAC addresses are in the locally-administered 02:00:5e:... space.
  - The SSID is a lab name and the PSK is known (see below).
  - No real network is contacted; the script only computes crypto and writes a file.

The PMKID is real crypto, not random bytes:

    PMK   = PBKDF2-HMAC-SHA1(passphrase, SSID, 4096, 32)
    PMKID = HMAC-SHA1(PMK, "PMK Name" || AP_MAC || STA_MAC)[:16]

so hashcat (-m 22000) and aircrack-ng can verify a candidate passphrase.

    SSID       : PEN210-PMKID
    Passphrase : copperlizard7   (this is the "flag" you recover; it IS in wordlist.txt)
    AP (BSSID) : 02:00:5e:08:bc:01   (your access point)   channel 1
    STA        : 02:00:5e:08:bc:02   (your client)

No third-party dependency: standard library only (struct, hmac, hashlib).
Pinned toolchain for solving the lab: hcxtools 6.3.x (hcxpcapngtool),
hashcat 6.2.6, aircrack-ng 1.7.

Usage:
    python3 generate_pmkid.py                 # writes pmkid.pcapng
    python3 generate_pmkid.py out.pcapng      # custom output path
"""
import sys, struct, hmac, hashlib

# ---- Lab identities (all fabricated, locally administered) -------------------
SSID       = b"PEN210-PMKID"
PASSPHRASE = b"copperlizard7"
AP         = "02:00:5e:08:bc:01"   # the access point you own  (channel 1)
STA        = "02:00:5e:08:bc:02"   # a client station you own

ANONCE = bytes.fromhex("cc" * 32)  # chosen by the AP (message 1)


def mac2b(m):
    return bytes.fromhex(m.replace(":", ""))


def compute_pmkid(pmk, aa, spa):
    """PMKID = HMAC-SHA1(PMK, 'PMK Name' || AP_MAC || STA_MAC) truncated to 128 bits."""
    return hmac.new(pmk, b"PMK Name" + aa + spa, hashlib.sha1).digest()[:16]


def pmkid_kde(pmkid):
    """RSN PMKID key-data element: 0xdd, len, OUI 00-0f-ac, data type 0x04, PMKID."""
    inner = b"\x00\x0f\xac\x04" + pmkid
    return bytes([0xdd, len(inner)]) + inner


def build_eapol_m1(anonce, key_data):
    """EAPOL-Key message 1 (no MIC in M1); key data carries the PMKID KDE."""
    desc = bytearray()
    desc += bytes([0x02])                   # descriptor type = RSN (WPA2)
    desc += struct.pack(">H", 0x008a)       # key information (M1: pairwise, ACK)
    desc += struct.pack(">H", 16)           # key length
    desc += struct.pack(">Q", 1)            # replay counter
    desc += anonce                          # 32-byte ANonce
    desc += b"\x00" * 16                     # EAPOL key IV
    desc += b"\x00" * 8                      # key RSC
    desc += b"\x00" * 8                      # reserved / key id
    desc += b"\x00" * 16                     # key MIC = 0 in message 1
    desc += struct.pack(">H", len(key_data))
    desc += key_data
    hdr = bytes([0x02, 0x03]) + struct.pack(">H", len(desc))  # ver 2, EAPOL-Key
    return hdr + bytes(desc)


# ---- 802.11 frame builders ---------------------------------------------------

def elt(tag, body):
    return bytes([tag, len(body)]) + body


def rsn_ie():
    return (b"\x01\x00\x00\x0f\xac\x04\x01\x00\x00\x0f\xac\x04"
            b"\x01\x00\x00\x0f\xac\x02\x00\x00")


def mgmt_hdr(subtype, a1, a2, a3, seq):
    fc = bytes([0x00 | (subtype << 4), 0x00])
    return (fc + b"\x00\x00" + mac2b(a1) + mac2b(a2) + mac2b(a3)
            + struct.pack("<H", seq << 4))


def data_from_ap(seq):                           # AP -> STA
    return (bytes([0x08, 0x02]) + b"\x00\x00"
            + mac2b(STA) + mac2b(AP) + mac2b(AP) + struct.pack("<H", seq << 4))


LLC_SNAP_EAPOL = b"\xaa\xaa\x03\x00\x00\x00\x88\x8e"


def beacon(seq):
    hdr = mgmt_hdr(8, "ff:ff:ff:ff:ff:ff", AP, AP, seq)
    fixed = struct.pack("<Q", 0) + struct.pack("<H", 100) + struct.pack("<H", 0x0411)
    tags = (elt(0x00, SSID)
            + elt(0x01, b"\x82\x84\x8b\x96\x0c\x12\x18\x24")
            + elt(0x03, b"\x01")
            + elt(0x30, rsn_ie()))
    return hdr + fixed + tags


def eapol_m1_frame(seq, eapol_bytes):
    return data_from_ap(seq) + LLC_SNAP_EAPOL + eapol_bytes


# ---- pcapng container (radiotap link type 127) ------------------------------

RADIOTAP = b"\x00\x00\x08\x00\x00\x00\x00\x00"


def pad4(b):
    return b + b"\x00" * ((4 - len(b) % 4) % 4)


def shb():
    body = struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)
    total = 12 + len(body)
    return struct.pack("<II", 0x0A0D0D0A, total) + body + struct.pack("<I", total)


def idb():
    body = struct.pack("<HHI", 127, 0, 0x40000)
    total = 12 + len(body)
    return struct.pack("<II", 0x00000001, total) + body + struct.pack("<I", total)


def epb(frame, ts_us):
    data = RADIOTAP + frame
    cap = len(data)
    body = struct.pack("<IIIII", 0, ts_us >> 32, ts_us & 0xFFFFFFFF, cap, cap) + pad4(data)
    total = 12 + len(body)
    return struct.pack("<II", 0x00000006, total) + body + struct.pack("<I", total)


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else "pmkid.pcapng"
    aa, spa = mac2b(AP), mac2b(STA)
    pmk = hashlib.pbkdf2_hmac("sha1", PASSPHRASE, SSID, 4096, 32)
    pmkid = compute_pmkid(pmk, aa, spa)
    m1 = build_eapol_m1(ANONCE, pmkid_kde(pmkid))

    frames = [beacon(10), beacon(11), eapol_m1_frame(3, m1)]
    blob = shb() + idb()
    ts = 1_700_000_100_000_000
    for i, f in enumerate(frames):
        blob += epb(f, ts + i * 50_000)
    with open(out, "wb") as fh:
        fh.write(blob)

    print(f"[+] wrote {len(frames)} frames to {out}")
    print(f"[+] SSID  = {SSID.decode()}   (PSK is known to the lab author)")
    print(f"[+] PMK   = {pmk.hex()}")
    print(f"[+] PMKID = {pmkid.hex()}")
    # The hashcat 22000 PMKID line (WPA*01*) this capture yields:
    line = "WPA*01*%s*%s*%s*%s***" % (
        pmkid.hex(), AP.replace(":", ""), STA.replace(":", ""), SSID.hex())
    print(f"[+] 22000 = {line}")


if __name__ == "__main__":
    main()
