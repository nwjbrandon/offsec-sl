#!/usr/bin/env python3
"""
pcap_read.py -- a tiny, standard-library-only Modbus/TCP pcap dissector for
SEC-100 Module 32. Use it if you do not have Wireshark/tshark installed.

    python3 -I pcap_read.py modbus_capture.pcap

It prints one line per TCP segment that carries a Modbus PDU: direction,
transaction id, function code (named), and the decoded fields. It only knows
the handful of function codes this lab uses. It is read-only and makes no
network calls.
"""
import struct
import sys

FUNCS = {
    0x01: "Read Coils",
    0x02: "Read Discrete Inputs",
    0x03: "Read Holding Registers",
    0x04: "Read Input Registers",
    0x05: "Write Single Coil",
    0x06: "Write Single Register",
    0x0F: "Write Multiple Coils",
    0x10: "Write Multiple Registers",
}


def ip_str(b):
    return ".".join(str(x) for x in b)


def decode_modbus(direction, pdu):
    if not pdu:
        return None
    fc = pdu[0]
    name = FUNCS.get(fc, f"Unknown/0x{fc:02X}")
    detail = ""
    try:
        if direction == "C->S" and fc in (0x01, 0x02, 0x03, 0x04) and len(pdu) >= 5:
            addr, qty = struct.unpack("!HH", pdu[1:5])
            detail = f"addr={addr} qty={qty}"
        elif direction == "C->S" and fc == 0x06 and len(pdu) >= 5:
            addr, val = struct.unpack("!HH", pdu[1:5])
            detail = f"WRITE register {addr} = {val}"
        elif direction == "C->S" and fc == 0x05 and len(pdu) >= 5:
            addr, val = struct.unpack("!HH", pdu[1:5])
            detail = f"WRITE coil {addr} = {'ON' if val == 0xFF00 else 'OFF'}"
        elif direction == "S->C" and fc in (0x03, 0x04) and len(pdu) >= 2:
            bc = pdu[1]
            regs = struct.unpack("!" + "H" * (bc // 2), pdu[2:2 + bc])
            detail = f"{len(regs)} regs: {list(regs)}"
        elif direction == "S->C" and fc in (0x05, 0x06) and len(pdu) >= 5:
            addr, val = struct.unpack("!HH", pdu[1:5])
            detail = f"ack {addr} = {val}"
    except struct.error:
        detail = "(truncated)"
    return name, detail


def parse(path):
    with open(path, "rb") as fh:
        data = fh.read()
    magic = struct.unpack("!I", data[:4])[0]
    if magic == 0xA1B2C3D4:
        endian = "!"
    elif magic == 0xD4C3B2A1:
        endian = "<"
    else:
        print("not a classic pcap file")
        return
    off = 24  # skip global header
    n = 0
    while off + 16 <= len(data):
        _, _, caplen, _ = struct.unpack(endian + "IIII", data[off:off + 16])
        off += 16
        frame = data[off:off + caplen]
        off += caplen
        if len(frame) < 14:
            continue
        ethertype = struct.unpack("!H", frame[12:14])[0]
        if ethertype != 0x0800:
            continue
        ip = frame[14:]
        ihl = (ip[0] & 0x0F) * 4
        proto = ip[9]
        src, dst = ip_str(ip[12:16]), ip_str(ip[16:20])
        if proto != 6:
            continue
        tcp = ip[ihl:]
        sport, dport = struct.unpack("!HH", tcp[0:4])
        data_off = (tcp[12] >> 4) * 4
        payload = tcp[data_off:]
        if not payload or (sport != 502 and dport != 502):
            continue
        # strip the 7-byte MBAP header
        if len(payload) < 8:
            continue
        trans_id, proto_id, length, unit = struct.unpack("!HHHB", payload[:7])
        pdu = payload[7:7 + (length - 1)]
        direction = "C->S" if dport == 502 else "S->C"
        res = decode_modbus(direction, pdu)
        if not res:
            continue
        name, detail = res
        n += 1
        print(f"#{n:<2} {direction}  {src}->{dst}  tid={trans_id}  "
              f"FC{pdu[0]:02d} {name:<24} {detail}")
    print(f"\n{n} Modbus PDU(s) decoded.")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("usage: python3 -I pcap_read.py modbus_capture.pcap")
        sys.exit(2)
    parse(sys.argv[1])
