#!/usr/bin/env python3
"""
server.py -- a SAFE, benign Modbus/TCP SERVER simulator for SEC-100 Module 32.

This pretends to be a tiny PLC on a water-treatment skid. It speaks real
Modbus/TCP, so you can practise reading and writing registers with ordinary
Modbus tooling -- WITHOUT any authentication, which is the whole point of the
lesson. Modbus has no concept of a username, password, or session: anyone who
can reach TCP/502 (here TCP/5020) can read and write everything.

It is deliberately simple and runs ONLY on the address you give it. In the lab
it is bound inside a container and published to 127.0.0.1 ONLY. It talks to no
real equipment and performs no real-world action. Every "effect" below is a
number changing in memory and a line printed to the log.

Register map (zero-based addresses, zero_mode=True):

  INPUT registers  (FC 04, read-only "sensors"):
    IR 0   tank level, 0-100 %          (rises when the pump is driven too hard)
    IR 1   line pressure, tenths of bar
    IR 2   motor temperature, deg C
    IR 9   ALARM flag: 0 = normal, 1 = overflow alarm latched

  HOLDING registers (FC 03 read / FC 06,16 write, "setpoints & config"):
    HR 0   device id code
    HR 1   firmware version (bcd-ish)
    HR 40  PUMP SPEED SETPOINT, 0-100 %  <-- writable "actuator command"
    HR 100.. planted MARKER string (ASCII, 2 chars per register)
    HR 200.. revealed only AFTER an unauthenticated overspeed write (see below)

  COILS (FC 01 read / FC 05 write):
    CO 0   pump enable (0/1)

Safety logic (pure simulation): a background thread reads HR 40. If the pump
setpoint is driven to an unsafe value (>= 80) it latches the overflow ALARM
(IR 9 = 1), pushes the tank level (IR 0) to 100, and writes a second marker
into HR 200.. so you can prove your unauthenticated WRITE changed the plant.
"""
import os
import threading
import time

from pymodbus.datastore import (
    ModbusSequentialDataBlock,
    ModbusServerContext,
    ModbusSlaveContext,
)
from pymodbus.server import StartTcpServer

HOST = os.environ.get("MODBUS_HOST", "0.0.0.0")
PORT = int(os.environ.get("MODBUS_PORT", "5020"))

MARKER = "SEC100{m0dbus_trusts_everyone}"          # read with FC 03 at HR 100
WRITE_MARKER = "SEC100{unauth_write_moved_the_plc}"  # appears at HR 200 after overspeed

OVERSPEED_THRESHOLD = 80  # HR40 at/above this latches the simulated overflow


def str_to_registers(text):
    """Pack an ASCII string into 16-bit registers, 2 chars per register."""
    raw = text.encode("ascii")
    if len(raw) % 2:
        raw += b"\x00"
    return [(raw[i] << 8) | raw[i + 1] for i in range(0, len(raw), 2)]


def build_context():
    size = 300
    hr = [0] * size
    ir = [0] * size

    # Static identity / sensor seed values.
    hr[0] = 0x0C01          # "device id"
    hr[1] = 0x0203          # "firmware v2.3"
    hr[40] = 10             # pump setpoint starts at a safe 10%
    ir[0] = 20              # tank level 20%
    ir[1] = 42              # 4.2 bar
    ir[2] = 55              # 55 C
    ir[9] = 0               # no alarm

    # Plant the read marker at HR 100.
    for i, reg in enumerate(str_to_registers(MARKER)):
        hr[100 + i] = reg

    store = ModbusSlaveContext(
        di=ModbusSequentialDataBlock(0, [0] * size),
        co=ModbusSequentialDataBlock(0, [0] * size),
        hr=ModbusSequentialDataBlock(0, hr),
        ir=ModbusSequentialDataBlock(0, ir),
        zero_mode=True,
    )
    return ModbusServerContext(slaves=store, single=True)


def plant_logic(context):
    """Background 'PLC scan': react to whatever the (unauthenticated) client writes."""
    write_regs = str_to_registers(WRITE_MARKER)
    latched = False
    while True:
        slave = context[0]
        setpoint = slave.getValues(3, 40, count=1)[0]  # FC3 -> holding registers
        pump_enabled = slave.getValues(1, 0, count=1)[0]  # FC1 -> coils

        if setpoint >= OVERSPEED_THRESHOLD:
            if not latched:
                print(
                    f"[PLC] ALARM: pump speed setpoint {setpoint}% exceeds safe "
                    f"limit {OVERSPEED_THRESHOLD}% -- SIMULATED tank overflow.",
                    flush=True,
                )
            latched = True
            slave.setValues(4, 0, [100])          # IR0 tank level -> 100%
            slave.setValues(4, 9, [1])            # IR9 alarm latched
            slave.setValues(3, 200, write_regs)   # reveal the write-proof marker
        else:
            # Normal operation: level tracks the setpoint roughly.
            level = min(70, 20 + setpoint // 2) if pump_enabled else 20
            if not latched:
                slave.setValues(4, 0, [level])
        time.sleep(0.5)


def main():
    context = build_context()
    t = threading.Thread(target=plant_logic, args=(context,), daemon=True)
    t.start()
    print(f"[PLC] benign Modbus/TCP simulator listening on {HOST}:{PORT}", flush=True)
    print("[PLC] NO AUTHENTICATION -- anyone who can reach this port owns the plant.",
          flush=True)
    StartTcpServer(context=context, address=(HOST, PORT))


if __name__ == "__main__":
    main()
