#!/usr/bin/env python3
# SOC-200 Module 09 - Network Detections
# Write a TINY, BENIGN libpcap file (no third-party data, no attack content)
# so Path B can exercise Zeek 6.0 / Suricata 7.0 end-to-end. Pure stdlib.
#   python3 -I gen_benign_pcap.py out.pcap
#
# Contents: one benign DNS A query/response (portal.corp.example -> 203.0.113.10)
# and one benign HTTP GET. Addresses are RFC1918/RFC5737 documentation ranges.
# This is deliberately NOT attack traffic; the attack shapes live in logs/.

import struct
import sys

PCAP_MAGIC = 0xA1B2C3D4
LINKTYPE_ETHERNET = 1


def ipv4_checksum(header):
    s = 0
    for i in range(0, len(header), 2):
        s += (header[i] << 8) + header[i + 1]
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return (~s) & 0xFFFF


def eth(dst, src, etype=0x0800):
    return dst + src + struct.pack("!H", etype)


def ipv4(src, dst, proto, payload):
    ihl_ver = (4 << 4) | 5
    total = 20 + len(payload)
    hdr = struct.pack("!BBHHHBBH4s4s", ihl_ver, 0, total, 0x1234, 0x4000,
                      64, proto, 0, src, dst)
    chk = ipv4_checksum(hdr)
    hdr = struct.pack("!BBHHHBBH4s4s", ihl_ver, 0, total, 0x1234, 0x4000,
                      64, proto, chk, src, dst)
    return hdr + payload


def udp(sport, dport, payload):
    # checksum 0 = not computed (legal for UDP/IPv4)
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload


def tcp(sport, dport, seq, ack, flags, payload):
    offset = (5 << 4)
    hdr = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, offset, flags,
                      65535, 0, 0)
    return hdr + payload


def dns_query(txid, name):
    q = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    for label in name.split("."):
        q += struct.pack("!B", len(label)) + label.encode()
    q += b"\x00" + struct.pack("!HH", 1, 1)  # type A, class IN
    return q


def pkt_record(data):
    ts_sec, ts_usec = 1762160000, 0
    return struct.pack("!IIII", ts_sec, ts_usec, len(data), len(data)) + data


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else "benign.pcap"
    mac_a = bytes.fromhex("020000000001")
    mac_b = bytes.fromhex("020000000002")
    ws = bytes([10, 0, 0, 50])
    res = bytes([10, 0, 0, 10])
    web = bytes([203, 0, 113, 10])

    packets = []
    # 1) benign DNS A query ws -> resolver
    q = dns_query(0x1a2b, "portal.corp.example")
    packets.append(eth(mac_b, mac_a) + ipv4(ws, res, 17, udp(40000, 53, q)))
    # 2) benign DNS response resolver -> ws (answer 203.0.113.10)
    ans = struct.pack("!HHHHHH", 0x1a2b, 0x8180, 1, 1, 0, 0)
    for label in "portal.corp.example".split("."):
        ans += struct.pack("!B", len(label)) + label.encode()
    ans += b"\x00" + struct.pack("!HH", 1, 1)
    ans += struct.pack("!HHHIH4s", 0xc00c, 1, 1, 300, 4, web)
    packets.append(eth(mac_a, mac_b) + ipv4(res, ws, 17, udp(53, 40000, ans)))
    # 3) benign HTTP GET ws -> web (SYN then data, minimal)
    get = (b"GET /index.html HTTP/1.1\r\nHost: portal.corp.example\r\n"
           b"User-Agent: curl/8.0\r\n\r\n")
    packets.append(eth(mac_b, mac_a)
                   + ipv4(ws, web, 6, tcp(44000, 80, 1000, 0, 0x02, b"")))
    packets.append(eth(mac_b, mac_a)
                   + ipv4(ws, web, 6, tcp(44000, 80, 1001, 1, 0x18, get)))

    with open(out, "wb") as f:
        f.write(struct.pack("!IHHIIII", PCAP_MAGIC, 2, 4, 0, 0, 65535,
                            LINKTYPE_ETHERNET))
        for p in packets:
            f.write(pkt_record(p))
    print("wrote %s (%d benign packets)" % (out, len(packets)))


if __name__ == "__main__":
    main()
