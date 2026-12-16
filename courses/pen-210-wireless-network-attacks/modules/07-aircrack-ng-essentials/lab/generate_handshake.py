#!/usr/bin/env python3
"""
generate_handshake.py - build a small, SYNTHETIC WPA2-PSK capture for offline study.

This writes a .pcap containing a complete, cryptographically VALID WPA2-Personal
(CCMP/AES, RSN) 4-way handshake for a lab network you "own", so you can practise
the whole aircrack-ng workflow (airodump-ng reading the file, then aircrack-ng
recovering the passphrase) WITHOUT any wireless hardware, monitor mode,
deauthentication, or capturing anyone's real traffic.

Everything here is fabricated locally and offline:
  - All MAC addresses are in the locally-administered 02:00:5e:... space.
  - The SSID is a lab name (PEN210-AIRLAB) and the PSK is known (see below).
  - No real network is contacted; the script only computes crypto and writes a file.

The handshake is real crypto, not random bytes: the per-frame Key MIC is computed
with the KCK derived from the passphrase, exactly as a station would, so
aircrack-ng and hashcat can verify a candidate passphrase against it.

    SSID       : PEN210-AIRLAB
    Passphrase : skyhammer77   (this is the "flag" you recover)
    AP (BSSID) : 02:00:5e:07:ac:01   (your access point)   channel 6
    STA        : 02:00:5e:07:ac:02   (your client)

Pinned dependency: scapy==2.6.1   (pip install scapy==2.6.1)
Pinned toolchain for solving the lab: aircrack-ng 1.7, tshark/Wireshark 4.2.x.

Usage:
    python3 generate_handshake.py                 # writes handshake-lab.pcap
    python3 generate_handshake.py out.pcap        # custom output path
"""
import sys, struct, hmac, hashlib
from scapy.all import (RadioTap, Dot11, Dot11Beacon, Dot11Elt, Dot11Auth,
                       Dot11AssoReq, Dot11AssoResp, LLC, SNAP, wrpcap, Raw)

# ---- Lab identities (all fabricated, locally administered) -------------------
SSID       = b"PEN210-AIRLAB"
PASSPHRASE = b"skyhammer77"
AP         = "02:00:5e:07:ac:01"   # the access point you own  (channel 6)
STA        = "02:00:5e:07:ac:02"   # a client station you own
CHANNEL    = 6

# Fixed nonces so the capture is byte-for-byte reproducible for every learner.
ANONCE = bytes.fromhex("aa" * 32)  # chosen by the AP  (message 1)
SNONCE = bytes.fromhex("bb" * 32)  # chosen by the STA (message 2)

# Key MIC lives at this byte offset inside the 802.1X EAPOL frame:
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
    """RSN information element: WPA2, group+pairwise CCMP, AKM = PSK."""
    return (b"\x01\x00"                       # RSN version 1
            b"\x00\x0f\xac\x04"               # group cipher suite: CCMP
            b"\x01\x00\x00\x0f\xac\x04"       # 1 pairwise cipher: CCMP
            b"\x01\x00\x00\x0f\xac\x02"       # 1 AKM suite: PSK
            b"\x00\x00")                      # RSN capabilities


def data_dot11(to_ds, seq):
    if to_ds:   # STA -> AP
        return Dot11(type=2, subtype=0, FCfield="to-DS",
                     addr1=AP, addr2=STA, addr3=AP, SC=(seq << 4))
    return Dot11(type=2, subtype=0, FCfield="from-DS",   # AP -> STA
                 addr1=STA, addr2=AP, addr3=AP, SC=(seq << 4))


def eapol_pkt(to_ds, seq, eapol_bytes):
    return (RadioTap() / data_dot11(to_ds, seq)
            / LLC(dsap=0xaa, ssap=0xaa, ctrl=3) / SNAP(OUI=0, code=0x888e)
            / Raw(load=eapol_bytes))


def beacon():
    d = Dot11(type=0, subtype=8, addr1="ff:ff:ff:ff:ff:ff",
              addr2=AP, addr3=AP, SC=(10 << 4))
    body = Dot11Beacon(timestamp=0, beacon_interval=100, cap="ESS+privacy")
    els = (Dot11Elt(ID="SSID", info=SSID)
           / Dot11Elt(ID="Rates", info=b"\x82\x84\x8b\x96\x0c\x12\x18\x24")
           / Dot11Elt(ID="DSset", info=bytes([CHANNEL]))
           / Dot11Elt(ID=48, info=rsn_ie()))
    return RadioTap() / d / body / els


def build():
    aa, spa = mac2b(AP), mac2b(STA)
    pmk = hashlib.pbkdf2_hmac("sha1", PASSPHRASE, SSID, 4096, 32)
    kck = derive_ptk(pmk, aa, spa, ANONCE, SNONCE)[:16]

    pkts = []
    # Discovery / join context so tools lock the ESSID, channel and WPA2/CCMP.
    pkts += [beacon(), beacon(), beacon()]
    pkts.append(RadioTap() / Dot11(type=0, subtype=11, addr1=AP, addr2=STA,
                addr3=AP, SC=(1 << 4)) / Dot11Auth(algo=0, seqnum=1, status=0))
    pkts.append(RadioTap() / Dot11(type=0, subtype=11, addr1=STA, addr2=AP,
                addr3=AP, SC=(11 << 4)) / Dot11Auth(algo=0, seqnum=2, status=0))
    pkts.append(RadioTap() / Dot11(type=0, subtype=0, addr1=AP, addr2=STA,
                addr3=AP, SC=(2 << 4))
                / Dot11AssoReq(cap="ESS+privacy", listen_interval=10)
                / Dot11Elt(ID="SSID", info=SSID)
                / Dot11Elt(ID="Rates", info=b"\x82\x84\x8b\x96")
                / Dot11Elt(ID=48, info=rsn_ie()))
    pkts.append(RadioTap() / Dot11(type=0, subtype=1, addr1=STA, addr2=AP,
                addr3=AP, SC=(12 << 4))
                / Dot11AssoResp(cap="ESS+privacy", status=0, AID=1))

    # The 4-way handshake (key_info: M1=0x008a M2=0x010a M3=0x13ca M4=0x030a).
    m1 = build_eapol(0x008a, ANONCE, replay=1)                                   # AP->STA
    m2 = build_eapol(0x010a, SNONCE, replay=1, kck=kck)                          # STA->AP (MIC)
    m3 = build_eapol(0x13ca, ANONCE, replay=2, kck=kck, key_data=b"\x00" * 22)   # AP->STA (MIC)
    m4 = build_eapol(0x030a, b"\x00" * 32, replay=2, kck=kck)                    # STA->AP (MIC)
    pkts.append(eapol_pkt(False, 3, m1))
    pkts.append(eapol_pkt(True, 13, m2))
    pkts.append(eapol_pkt(False, 4, m3))
    pkts.append(eapol_pkt(True, 14, m4))
    return pkts, pmk, kck


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else "handshake-lab.pcap"
    pkts, pmk, kck = build()
    wrpcap(out, pkts)
    print(f"[+] wrote {len(pkts)} frames to {out}")
    print(f"[+] SSID    = {SSID.decode()}   channel {CHANNEL}")
    print(f"[+] BSSID   = {AP}   STA = {STA}")
    print(f"[+] PSK is known to the lab author; recover it with aircrack-ng.")
    print(f"[+] PMK     = {pmk.hex()}")
    print(f"[+] KCK     = {kck.hex()}")


if __name__ == "__main__":
    main()
