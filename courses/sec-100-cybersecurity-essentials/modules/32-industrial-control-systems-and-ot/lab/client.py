#!/usr/bin/env python3
"""
client.py -- a tiny Modbus/TCP CLIENT for SEC-100 Module 32.

A stand-in for the kind of engineering/HMI tool that talks to a PLC. It proves
the core OT lesson first-hand: you can read and WRITE a live controller's
registers with no credentials of any kind.

Point it at the LOCAL simulator ONLY (default 127.0.0.1:5020). NEVER aim it at
a real device, a real plant network, or any address you do not own.

Examples:
  python3 client.py read-holding 0 10          # read 10 holding registers from 0
  python3 client.py read-input 0 10            # read 10 input registers (sensors)
  python3 client.py read-coils 0 4             # read 4 coils
  python3 client.py decode-marker 100 24       # read + ASCII-decode a marker
  python3 client.py write-register 40 90       # write setpoint 90 (overspeed!)
  python3 client.py write-coil 0 1             # turn the pump enable coil on

Install the pinned client lib on the host with:  pip install -r requirements.txt
Or run it inside the container:  docker compose exec modbus-sim python /app/client.py ...
"""
import argparse
import sys

from pymodbus.client import ModbusTcpClient


def regs_to_str(regs):
    out = bytearray()
    for r in regs:
        out.append((r >> 8) & 0xFF)
        out.append(r & 0xFF)
    return out.split(b"\x00", 1)[0].decode("ascii", errors="replace")


def main():
    p = argparse.ArgumentParser(description="SEC-100 M32 local Modbus client (lab only)")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=5020)
    sub = p.add_subparsers(dest="cmd", required=True)

    for name in ("read-holding", "read-input", "read-coils"):
        s = sub.add_parser(name)
        s.add_argument("address", type=int)
        s.add_argument("count", type=int, nargs="?", default=1)

    s = sub.add_parser("decode-marker")
    s.add_argument("address", type=int)
    s.add_argument("count", type=int, nargs="?", default=24)

    s = sub.add_parser("write-register")
    s.add_argument("address", type=int)
    s.add_argument("value", type=int)

    s = sub.add_parser("write-coil")
    s.add_argument("address", type=int)
    s.add_argument("value", type=int)

    args = p.parse_args()
    client = ModbusTcpClient(args.host, port=args.port, timeout=3)
    if not client.connect():
        print(f"could not connect to {args.host}:{args.port} -- is the lab up?")
        sys.exit(1)

    try:
        if args.cmd == "read-holding":
            rr = client.read_holding_registers(args.address, count=args.count)
            print(rr.registers)
        elif args.cmd == "read-input":
            rr = client.read_input_registers(args.address, count=args.count)
            print(rr.registers)
        elif args.cmd == "read-coils":
            rr = client.read_coils(args.address, count=args.count)
            print(rr.bits[: args.count])
        elif args.cmd == "decode-marker":
            rr = client.read_holding_registers(args.address, count=args.count)
            print(regs_to_str(rr.registers))
        elif args.cmd == "write-register":
            client.write_register(args.address, args.value)
            print(f"wrote {args.value} to holding register {args.address} (no auth required)")
        elif args.cmd == "write-coil":
            client.write_coil(args.address, bool(args.value))
            print(f"wrote {bool(args.value)} to coil {args.address} (no auth required)")
    finally:
        client.close()


if __name__ == "__main__":
    main()
