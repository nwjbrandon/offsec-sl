#!/usr/bin/env python3
"""
Detection concept (TLS fingerprinting): compute a JA3 fingerprint from a TLS ClientHello.

JA3 (Salesforce) hashes a comma-joined string of five fields pulled from the ClientHello:
    SSLVersion,Ciphers,Extensions,EllipticCurves,EllipticCurvePointFormats
(each field is a '-'-joined list of decimal values, GREASE values removed), then MD5s it. Because a
given TLS client library produces a characteristic field ordering, its JA3 is a stable fingerprint of
the CLIENT SOFTWARE, independent of destination or certificate - so a "browser" flow carrying a JA3
that matches a C2 toolkit (or that no real browser emits) is a strong signal even under encryption.

This is the fingerprinting half of TLS inspection; the lab does NOT run SSL-bump/MITM (see content.md).

Input: either
  * a raw file containing a TLS ClientHello (record starting 0x16 03, or the handshake starting 0x01)
  * a libpcap .pcap capture; the first ClientHello found is used.

Capture one on the Docker bridge while running `beacon.py https`:
    # find the bridge: docker network inspect <project>_corp -f '{{.Id}}' | cut -c1-12  -> br-<id>
    sudo tcpdump -i br-xxxxxxxx -w hello.pcap 'tcp port 443'
    python3 scripts/ja3_from_clienthello.py hello.pcap
"""
import hashlib
import struct
import sys

GREASE = {0x0a0a + n * 0x1010 for n in range(16)}


def find_clienthello_in_pcap(data):
    if len(data) < 24:
        return None
    magic = data[:4]
    if magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        endian = ">"
    elif magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        endian = "<"
    else:
        return None
    linktype = struct.unpack(endian + "I", data[20:24])[0]
    off = 24
    while off + 16 <= len(data):
        _, _, incl, _ = struct.unpack(endian + "IIII", data[off:off + 16])
        off += 16
        pkt = data[off:off + incl]
        off += incl
        payload = l2_to_tcp_payload(pkt, linktype)
        if payload and len(payload) > 5 and payload[0] == 0x16 and payload[5] == 0x01:
            return payload
    return None


def l2_to_tcp_payload(pkt, linktype):
    try:
        if linktype == 1:            # Ethernet
            eth = 14
            ethertype = struct.unpack(">H", pkt[12:14])[0]
            if ethertype == 0x8100:  # VLAN tag
                eth += 4
                ethertype = struct.unpack(">H", pkt[16:18])[0]
            if ethertype != 0x0800:
                return None
            ipoff = eth
        elif linktype == 101:        # raw IP
            ipoff = 0
        elif linktype == 113:        # Linux cooked
            ipoff = 16
        else:
            return None
        ihl = (pkt[ipoff] & 0x0F) * 4
        if pkt[ipoff + 9] != 6:      # not TCP
            return None
        tcpoff = ipoff + ihl
        dataoff = (pkt[tcpoff + 12] >> 4) * 4
        return pkt[tcpoff + dataoff:]
    except (IndexError, struct.error):
        return None


def ja3(record):
    # Accept a full TLS record (0x16 ...) or a bare handshake (0x01 ...).
    hs = record[5:] if record[0] == 0x16 else record
    if not hs or hs[0] != 0x01:
        raise ValueError("not a ClientHello")
    p = 4                                   # skip handshake type(1)+length(3)
    version = struct.unpack(">H", hs[p:p + 2])[0]; p += 2
    p += 32                                 # random
    sid_len = hs[p]; p += 1 + sid_len       # session id
    cs_len = struct.unpack(">H", hs[p:p + 2])[0]; p += 2
    ciphers = [struct.unpack(">H", hs[p + i:p + i + 2])[0] for i in range(0, cs_len, 2)]
    p += cs_len
    comp_len = hs[p]; p += 1 + comp_len     # compression methods

    exts, curves, points = [], [], []
    if p + 2 <= len(hs):
        ext_total = struct.unpack(">H", hs[p:p + 2])[0]; p += 2
        end = p + ext_total
        while p + 4 <= end:
            etype = struct.unpack(">H", hs[p:p + 2])[0]
            elen = struct.unpack(">H", hs[p + 2:p + 4])[0]
            edata = hs[p + 4:p + 4 + elen]
            p += 4 + elen
            exts.append(etype)
            if etype == 0x000a and len(edata) >= 2:          # supported_groups
                glen = struct.unpack(">H", edata[:2])[0]
                curves = [struct.unpack(">H", edata[2 + i:4 + i])[0] for i in range(0, glen, 2)]
            elif etype == 0x000b and len(edata) >= 1:        # ec_point_formats
                plen = edata[0]
                points = list(edata[1:1 + plen])

    def clean(vals):
        return [v for v in vals if v not in GREASE]

    fields = [
        str(version),
        "-".join(str(v) for v in clean(ciphers)),
        "-".join(str(v) for v in clean(exts)),
        "-".join(str(v) for v in clean(curves)),
        "-".join(str(v) for v in points),
    ]
    ja3_str = ",".join(fields)
    return ja3_str, hashlib.md5(ja3_str.encode()).hexdigest()


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: ja3_from_clienthello.py <hello.bin | capture.pcap>")
    data = open(sys.argv[1], "rb").read()
    record = find_clienthello_in_pcap(data) or data
    try:
        ja3_str, digest = ja3(record)
    except (ValueError, IndexError, struct.error) as exc:
        sys.exit(f"[!] could not parse a ClientHello: {exc}")
    print(f"JA3 string: {ja3_str}")
    print(f"JA3 MD5   : {digest}")
    print("\nDetection rule: compare this fingerprint against a browser baseline / known-bad list;")
    print("a 'web' flow whose JA3 matches a C2 toolkit or no real browser is suspicious under TLS.")


if __name__ == "__main__":
    main()
