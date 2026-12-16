# Lab: Industrial Control Systems and OT

Course: SEC-100 (Cybersecurity Essentials) · Module 32 · Level 100

## Goal

Learn the single most important OT security lesson by living it: **classic ICS
protocols have no authentication.** Against a **local, benign PLC simulator** you
will:

1. **Connect** with no credentials and **read** a controller's registers (sensors
   and setpoints).
2. **Recover a planted marker** stored in the holding registers.
3. **Write** to a "setpoint" register, drive it into an unsafe range, and watch the
   **simulated plant react** (a tank overflows, an alarm latches) -- proving that an
   unauthenticated write changes the process.
4. **Analyse a provided Modbus packet capture** and identify the commands an
   "attacker" sent, including the register they wrote.

Everything runs **on your own machine**. The simulator is a small pymodbus server
in a pinned Docker container, published to **127.0.0.1 only**. It drives no real
equipment; every "effect" is a number in memory and a line in a log.

> **LAB ONLY -- READ THIS TWICE.** Real ICS/OT devices (PLCs, RTUs, HMIs, drives,
> safety systems) are **fragile and safety-critical**. A single unexpected packet
> has crashed real controllers and, in documented incidents, endangered people and
> plant. **Never** point any Modbus (or other ICS) tool at a device, a plant
> network, a vendor's demo gear, or any address you do not own and are not
> explicitly authorised and safe to test. In this lab you talk to
> **127.0.0.1:5020 and nothing else.** There is no exercise here that touches the
> outside world, and you must not invent one.

## Requirements

- **Docker + Compose v2** (`docker compose version`). First `up --build` needs
  internet once to fetch `python:3.11.9-slim` and `pymodbus==3.6.9`.
- To run the **client on the host**: Python 3 and `pip install -r requirements.txt`
  (pins `pymodbus==3.6.9`). Prefer a virtualenv. **No host install needed** if you
  run the client inside the container with `docker compose exec` (shown below).
- The **pcap exercise** needs only the Python standard library (`pcap_read.py`), or
  Wireshark/`tshark` if you have it.
- No special host privileges beyond running Docker.

You do **not** need the `answers/` directory to solve this. Track what you recover
in a file called `findings.txt` in this directory and run `python3 -I check.py` to
grade yourself.

## Files in this lab

| File | What it is |
|---|---|
| `docker-compose.yml` | Pinned build of the simulator, bound to loopback only |
| `Dockerfile` | `python:3.11.9-slim` + `pymodbus==3.6.9` |
| `server.py` | The benign Modbus/TCP PLC simulator (readable; shows the register map) |
| `client.py` | A small Modbus client CLI: read/write registers and coils |
| `pcap_read.py` | Stdlib-only Modbus pcap dissector (if you lack Wireshark) |
| `modbus_capture.pcap` | The capture you analyse in the last exercise |
| `generate_pcap.py` | How that capture was built (for the curious; no need to run) |
| `requirements.txt` | Host-side dependency (pinned pymodbus) |
| `check.py` | Self-checker: reads your `findings.txt`, grades each exercise |

> `server.py` is deliberately readable and documents its own register map and its
> "safety" logic. Reading the simulator is fair game -- real attackers read vendor
> manuals. The markers themselves are not spoiled there.

## Setup

```bash
cd lab
docker compose up -d --build          # build + start the PLC simulator
docker compose ps                     # should show sec100-m32-modbus running
docker compose logs modbus-sim        # should print the "listening / NO AUTH" banner
```

Two ways to run the client:

```bash
# (a) inside the container -- nothing to install on the host:
docker compose exec modbus-sim python /app/client.py read-holding 0 10

# (b) on the host, after `pip install -r requirements.txt`:
python3 client.py read-holding 0 10
```

Both talk to the same simulator. The rest of this README uses the host form.

## Network diagram

```
   YOUR MACHINE (everything is local)
   +-------------------------------------------------------------+
   |                                                             |
   |  client.py / pcap_read.py          Docker container         |
   |  (engineering "HMI")               sec100-m32-modbus        |
   |        |                           +----------------------+ |
   |        |  Modbus/TCP                | server.py (pymodbus) | |
   |        +--------------------------->|  PLC simulator       | |
   |          127.0.0.1:5020            |  IR/HR/coils in RAM  | |
   |          NO AUTHENTICATION          +----------------------+ |
   |                                                             |
   +-------------------------------------------------------------+
         (loopback only -- never leaves the host)
```

## Exercises

Work them in order; each builds on the last. Record findings in `findings.txt`.

### Exercise 1 -- Connect with no credentials and read the controller

Bring the lab up. Using `client.py`, read the first 10 **holding registers** and
the first 10 **input registers**. Notice what you were *not* asked for: no
username, no password, no key, no handshake beyond TCP.

**Success:** you can state the value of holding register 0 (the "device id") and of
holding register 40 (the "pump speed setpoint"), and the current tank-level reading
in input register 0 -- all retrieved with zero credentials. Write a one-line note in
`findings.txt` naming what authentication the protocol required of you.

### Exercise 2 -- Recover the planted marker

A string marker is stored in the holding registers starting at address **100**,
packed two ASCII characters per 16-bit register. Read that region and decode it back
to text.

**Success:** recover the marker `SEC100{...}` and paste it into `findings.txt`.
(`client.py` has a `decode-marker` helper, but make sure you understand *why* the
bytes become text -- the answer key explains the packing.)

### Exercise 3 -- Write a register and watch the plant react

The PLC exposes a writable **pump speed setpoint** in holding register **40**
(0-100 %). The simulated safety logic treats **>= 80 %** as unsafe.

1. Read input registers 0 (tank level) and 9 (alarm flag) and note the "before"
   values.
2. **Write** an overspeed value (e.g. 90) to holding register 40 -- with no
   credentials.
3. Re-read input registers 0 and 9, and watch `docker compose logs modbus-sim`.
4. The controller reveals a second marker in the holding registers starting at
   address **200**. Read and decode it.

**Success:** input register 0 rises to 100 and input register 9 latches to 1 after
your write, the log prints a SIMULATED overflow alarm, and you recover the
write-proof marker `SEC100{...}` into `findings.txt`. (To reset the simulated plant,
write a safe value like 10 back to register 40, or just `docker compose restart
modbus-sim`.)

### Exercise 4 -- Analyse the captured attack traffic

Open `modbus_capture.pcap`. It is a short Modbus/TCP conversation between an
engineering workstation (192.168.95.10) and a PLC (192.168.95.50) on TCP/502.

```bash
python3 -I pcap_read.py modbus_capture.pcap     # no Wireshark needed
# or, if you have it:
tshark -r modbus_capture.pcap -O modbus
```

Identify **which operations are reads and which are writes**, the **register the
attacker wrote and the value they set**, the **function code name** of that write,
and the **second write** command in the capture.

**Success:** in `findings.txt` record the written register and value, the write's
function-code name, and the coil-write command. There is no authentication anywhere
in the capture -- note that too.

### Exercise 5 -- Tie it together (grade yourself)

You have now read and written a live controller's process variables with no
credentials, and seen the same pattern on the wire. Run the self-checker:

```bash
python3 -I check.py
```

**Success:** `5/5 checks passed.` Then, in `findings.txt`, add two short lines:
(a) which OT security priority (availability/safety, integrity, confidentiality) was
violated first and why, and (b) one IEC 62443-style control (e.g. network
segmentation into zones/conduits, or a protocol-aware monitoring sensor) that would
have stopped the write you performed. The answer key discusses both.

## Teardown

```bash
docker compose down            # stop + remove the container (no state persists)
docker image rm sec100-m32-modbus:3.6.9   # optional: remove the built image
rm -f findings.txt             # optional: clear your notes
# if you made a host virtualenv: deactivate && rm -rf .venv
```

Nothing in this lab persists state or opens a port beyond loopback, so teardown is
complete once the container is removed.
