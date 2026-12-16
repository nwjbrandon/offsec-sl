#!/usr/bin/env python3
"""
generate_wpa2_capture.py - build a small, SYNTHETIC WPA2-PSK (CCMP) capture for
offline study with Wireshark / tshark.

The file contains a complete, decryptable exchange on ONE fabricated network:

  * a WPA2-PSK beacon (RSN IE advertising CCMP + PSK),
  * open-system authentication and association,
  * a full 4-way EAPOL handshake (M1..M4) with correct Key MICs,
  * two CCMP-encrypted data frames (one uplink, one downlink) carrying UDP.

Because the passphrase, SSID and nonces are all known, anyone can type the PSK
into Wireshark (or pass it to tshark) and decrypt the data frames - no radio,
no monitor mode, and no capturing of anyone else's traffic.

Everything here is fabricated locally:
  * MAC addresses live in the locally-administered 02:00:5e:... space.
  * The SSID is a lab name (PEN210-LAB).
  * No real network is contacted; the script only writes a .pcap file.

Pinned dependencies:
    scapy==2.6.1
    cryptography==43.0.1
    (pip install scapy==2.6.1 cryptography==43.0.1)

Usage:
    python3 generate_wpa2_capture.py               # writes wpa2-lab.pcap
    python3 generate_wpa2_capture.py out.pcap      # custom output path

Lab facts the learner is told:
    SSID        : PEN210-LAB
    Passphrase  : Highland-Marmot-2026
    AP  / BSSID : 02:00:5e:20:00:01  (channel 6)
    Station     : 02:00:5e:aa:00:42
The flag to recover lives in a decrypted UDP payload.
"""
import os
import sys
import hmac
import struct
import hashlib

from scapy.all import RadioTap, Dot11, Dot11Beacon, Dot11Elt, Dot11Auth, \
    Dot11AssoReq, Dot11AssoResp, LLC, SNAP, IP, UDP, Raw, wrpcap
from cryptography.hazmat.primitives.ciphers.aead import AESCCM
from cryptography.hazmat.primitives.keywrap import aes_key_wrap

# ---- Lab identities (all fabricated / locally administered) ------------------
BSSID = "02:00:5e:20:00:01"   # the access point (the "authenticator")
STA   = "02:00:5e:aa:00:42"   # our lab client (the "supplicant")
BCAST = "ff:ff:ff:ff:ff:ff"
SSID  = "PEN210-LAB"
PASSPHRASE = "Highland-Marmot-2026"
CHANNEL = 6

# Deterministic nonces so the capture is byte-for-byte reproducible.
ANONCE = bytes.fromhex("1bca8d9e" * 8)          # 32 bytes, from the AP
SNONCE = bytes.fromhex("5e7740a2" * 8)          # 32 bytes, from the station
GTK    = bytes.fromhex("00112233445566778899aabbccddeeff")

FLAG = b"FLAG{wpa2_psk_decrypted_in_wireshark}"

# RSN information element body (CCMP group + pairwise, PSK AKM).
RSN_IE_BODY = bytes.fromhex(
    "0100"            # RSN version 1
    "000fac04"        # group cipher suite: CCMP
    "0100" "000fac04" # 1 pairwise cipher: CCMP
    "0100" "000fac02" # 1 AKM suite: PSK
    "0000"            # RSN capabilities
)


# ---- small helpers -----------------------------------------------------------
def mac2bytes(mac):
    return bytes.fromhex(mac.replace(":", ""))


def sc(seq, frag=0):
    """802.11 Sequence Control value from a sequence number."""
    return (seq << 4) | (frag & 0x0F)


# ---- WPA2 key hierarchy ------------------------------------------------------
def prf(key, label, data, nbytes):
    """IEEE 802.11 PRF built on HMAC-SHA1."""
    out = b""
    i = 0
    while len(out) < nbytes:
        out += hmac.new(key, label + b"\x00" + data + bytes([i]), hashlib.sha1).digest()
        i += 1
    return out[:nbytes]


def derive_keys(passphrase, ssid, ap_mac, sta_mac, anonce, snonce):
    """Return (PMK, KCK, KEK, TK) for WPA2-PSK / CCMP."""
    pmk = hashlib.pbkdf2_hmac("sha1", passphrase.encode(), ssid.encode(), 4096, 32)
    aa, spa = mac2bytes(ap_mac), mac2bytes(sta_mac)
    data = (min(aa, spa) + max(aa, spa)
            + min(anonce, snonce) + max(anonce, snonce))
    ptk = prf(pmk, b"Pairwise key expansion", data, 48)
    return pmk, ptk[0:16], ptk[16:32], ptk[32:48]


# ---- EAPOL-Key frame builder -------------------------------------------------
def build_eapol(key_info, replay, nonce, key_data, kck=None):
    """Assemble one EAPOL-Key frame; compute the MIC when the MIC bit is set."""
    desc_type = b"\x02"                       # RSN key descriptor
    key_length = struct.pack(">H", 16)        # pairwise CCMP temporal key
    replay_c = struct.pack(">Q", replay)
    key_iv = b"\x00" * 16
    key_rsc = b"\x00" * 8
    key_id = b"\x00" * 8
    mic = b"\x00" * 16
    kdl = struct.pack(">H", len(key_data))

    pre_mic = (desc_type + struct.pack(">H", key_info) + key_length + replay_c
               + nonce + key_iv + key_rsc + key_id)
    body = pre_mic + mic + kdl + key_data
    eapol_hdr = b"\x02\x03" + struct.pack(">H", len(body))      # 802.1X header
    eapol = eapol_hdr + body

    if kck is not None and (key_info & 0x0100):                 # Key MIC bit set
        computed = hmac.new(kck, eapol, hashlib.sha1).digest()[:16]
        mic_off = len(eapol_hdr) + len(pre_mic)
        eapol = eapol[:mic_off] + computed + eapol[mic_off + 16:]
    return eapol


# ---- CCMP (AES-CCM) data-frame encryption ------------------------------------
def ccmp_header(pn, keyid=0):
    b = pn.to_bytes(6, "little")              # PN0..PN5, little-endian
    return bytes([b[0], b[1], 0x00, (keyid << 6) | 0x20, b[2], b[3], b[4], b[5]])


def ccmp_encrypt(tk, fc0, fc1, a1, a2, a3, pn, plaintext):
    nonce = bytes([0x00]) + a2 + pn.to_bytes(6, "big")          # flags|A2|PN(BE)
    aad = bytes([fc0 & 0x8F, fc1 & 0xC7]) + a1 + a2 + a3 + b"\x00\x00"
    ct = AESCCM(tk, tag_length=8).encrypt(nonce, plaintext, aad)
    return ccmp_header(pn) + ct


# ---- management / data frame factories ---------------------------------------
def beacon(seq):
    d = Dot11(type=0, subtype=8, addr1=BCAST, addr2=BSSID, addr3=BSSID, SC=sc(seq))
    body = Dot11Beacon(timestamp=0, beacon_interval=100, cap="ESS+privacy")
    return (RadioTap() / d / body
            / Dot11Elt(ID="SSID", info=SSID.encode())
            / Dot11Elt(ID="Rates", info=b"\x82\x84\x8b\x96\x0c\x12\x18\x24")
            / Dot11Elt(ID="DSset", info=bytes([CHANNEL]))
            / Dot11Elt(ID=48, info=RSN_IE_BODY))


def auth(src, dst, seqnum, scn):
    d = Dot11(type=0, subtype=11, addr1=dst, addr2=src, addr3=BSSID, SC=sc(scn))
    return RadioTap() / d / Dot11Auth(algo=0, seqnum=seqnum, status=0)


def assoc_req(seq):
    d = Dot11(type=0, subtype=0, addr1=BSSID, addr2=STA, addr3=BSSID, SC=sc(seq))
    body = Dot11AssoReq(cap="ESS+privacy", listen_interval=10)
    return (RadioTap() / d / body
            / Dot11Elt(ID="SSID", info=SSID.encode())
            / Dot11Elt(ID="Rates", info=b"\x82\x84\x8b\x96")
            / Dot11Elt(ID=48, info=RSN_IE_BODY))


def assoc_resp(seq):
    d = Dot11(type=0, subtype=1, addr1=STA, addr2=BSSID, addr3=BSSID, SC=sc(seq))
    body = Dot11AssoResp(cap="ESS+privacy", status=0, AID=0xC001)
    return (RadioTap() / d / body
            / Dot11Elt(ID="Rates", info=b"\x82\x84\x8b\x96"))


def eapol_frame(src, dst, from_ds, eapol_bytes, seq):
    fc = "from-DS" if from_ds else "to-DS"
    d = Dot11(type=2, subtype=0, FCfield=fc, addr1=dst, addr2=src, addr3=BSSID, SC=sc(seq))
    return RadioTap() / d / LLC(dsap=0xAA, ssap=0xAA, ctrl=3) / SNAP(code=0x888E) / Raw(eapol_bytes)


def data_frame(tk, uplink, pn, inner_bytes, seq):
    """A CCMP-protected data frame carrying `inner_bytes` (LLC/SNAP + IP...)."""
    if uplink:                                 # STA -> AP (ToDS)
        src, dst, fc = STA, BSSID, "to-DS+protected"
    else:                                      # AP -> STA (FromDS)
        src, dst, fc = BSSID, STA, "from-DS+protected"
    d = Dot11(type=2, subtype=0, FCfield=fc, addr1=dst, addr2=src, addr3=BSSID, SC=sc(seq))
    raw = bytes(d)                             # header bytes for AAD fields
    fc0, fc1 = raw[0], raw[1]
    a1, a2, a3 = mac2bytes(dst), mac2bytes(src), mac2bytes(BSSID)
    enc = ccmp_encrypt(tk, fc0, fc1, a1, a2, a3, pn, inner_bytes)
    return RadioTap() / d / Raw(enc)


def udp_payload(src_ip, dst_ip, sport, dport, payload):
    pkt = (LLC(dsap=0xAA, ssap=0xAA, ctrl=3) / SNAP(code=0x0800)
           / IP(src=src_ip, dst=dst_ip, ttl=64)
           / UDP(sport=sport, dport=dport) / Raw(payload))
    return bytes(pkt)


# ---- assemble the capture ----------------------------------------------------
def build():
    pmk, kck, kek, tk = derive_keys(PASSPHRASE, SSID, BSSID, STA, ANONCE, SNONCE)

    pkts = []
    pkts.append(beacon(seq=100))

    # join: open-system auth then association
    pkts.append(auth(STA, BSSID, seqnum=1, scn=10))
    pkts.append(auth(BSSID, STA, seqnum=2, scn=101))
    pkts.append(assoc_req(seq=11))
    pkts.append(assoc_resp(seq=102))

    # 4-way handshake ---------------------------------------------------------
    # M1  AP -> STA : ANonce, Key ACK
    m1 = build_eapol(0x008A, 1, ANONCE, b"")
    pkts.append(eapol_frame(BSSID, STA, True, m1, seq=103))

    # M2  STA -> AP : SNonce, MIC, RSN IE
    m2_kd = bytes([48, len(RSN_IE_BODY)]) + RSN_IE_BODY
    m2 = build_eapol(0x010A, 1, SNONCE, m2_kd, kck=kck)
    pkts.append(eapol_frame(STA, BSSID, False, m2, seq=12))

    # M3  AP -> STA : ANonce, MIC, Install, encrypted (RSN IE + GTK KDE)
    gtk_kde = bytes([0xDD, 22, 0x00, 0x0F, 0xAC, 0x01, 0x01, 0x00]) + GTK
    kd_plain = bytes([48, len(RSN_IE_BODY)]) + RSN_IE_BODY + gtk_kde
    if len(kd_plain) % 8:                       # pad to a multiple of 8 for AES key wrap
        kd_plain += b"\xdd"                     # pad marker, then zeros
        while len(kd_plain) % 8:
            kd_plain += b"\x00"
    m3_kd = aes_key_wrap(kek, kd_plain)
    m3 = build_eapol(0x13CA, 2, ANONCE, m3_kd, kck=kck)
    pkts.append(eapol_frame(BSSID, STA, True, m3, seq=104))

    # M4  STA -> AP : MIC, Secure
    m4 = build_eapol(0x030A, 2, b"\x00" * 32, b"", kck=kck)
    pkts.append(eapol_frame(STA, BSSID, False, m4, seq=13))

    # encrypted data ----------------------------------------------------------
    # uplink request (STA -> AP), PN 1
    up = udp_payload("192.168.50.50", "192.168.50.1", 40000, 9999,
                     b"GET /flag station=" + mac2bytes(STA).hex().encode())
    pkts.append(data_frame(tk, True, 1, up, seq=14))

    # downlink response (AP -> STA), PN 1, carrying the flag
    down = udp_payload("192.168.50.1", "192.168.50.50", 9999, 40000,
                       b"200 OK " + FLAG)
    pkts.append(data_frame(tk, False, 1, down, seq=105))

    return pkts, (pmk, kck, kek, tk)


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else "wpa2-lab.pcap"
    pkts, (pmk, kck, kek, tk) = build()
    wrpcap(out, pkts)
    print(f"[+] wrote {len(pkts)} frames to {out}")
    print(f"    PMK = {pmk.hex()}")
    print(f"    TK  = {tk.hex()}")


if __name__ == "__main__":
    main()
