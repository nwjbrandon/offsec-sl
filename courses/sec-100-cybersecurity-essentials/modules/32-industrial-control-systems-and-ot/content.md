# Industrial Control Systems and OT

Course: SEC-100 (Cybersecurity Essentials) · Module 32 · Level 100 (OSCC-SEC)
Previous: Security of Embedded Systems · Next: Risk Management in Cybersecurity

Module 31 looked *inside* a single embedded device -- its firmware, its microcontroller, its lack of
updates. This module zooms out to the systems those devices add up to when they **run physical
processes**: the pumps, valves, turbines, conveyor belts, and breakers that move water, generate power,
refine fuel, and build cars. That world is called **OT** (Operational Technology), and the computers
that control it are **Industrial Control Systems** (ICS). It is where cybersecurity stops being about
data and starts being about **physics and human safety**.

The single most important idea in this module fits in one sentence: **in OT, the priorities of
classic IT security are turned upside down -- availability and safety come first, confidentiality
usually comes last -- and most of the installed base speaks protocols that were designed with no
security at all.** Everything else here is a consequence of that sentence.

> **Awareness-level and defensive.** This is a Level 100 overview. The case studies below describe
> *what happened* and *why it mattered*, not how to reproduce an attack. The lab is a **local,
> benign simulator** on a machine you own. **Never** send ICS traffic to a real device or plant
> network: industrial equipment is fragile and safety-critical, and probing it can injure people or
> damage plant. Authorised, local-only targets -- that is the rule, not a footnote.

## Learning objectives

By the end of this module you should be able to:

1. Define **ICS** and **OT** and identify the core components -- **SCADA, DCS, PLC, RTU, HMI,
   historian, sensors and actuators** -- and the sectors that depend on them (energy, water,
   manufacturing, transport).
2. Explain how OT security **differs from IT security**: the **priority inversion** (availability and
   safety over integrity over confidentiality), long-lived legacy systems, and fragile proprietary
   protocols.
3. Describe the **Purdue reference model** and explain why **IT/OT convergence** creates new risk.
4. Name the common **ICS protocols** (Modbus, DNP3, EtherNet/IP, PROFINET, OPC UA) and explain their
   historical **lack of authentication**.
5. Summarise, at awareness level, landmark ICS incidents (**Stuxnet, Industroyer/CRASHOVERRIDE,
   TRITON/TRISIS**, pipeline disruptions) and what defenders learned from each.
6. Map ICS defences to recognised frameworks (**IEC 62443, NIST SP 800-82, the ICS Cyber Kill Chain,
   MITRE ATT&CK for ICS**) and list concrete mitigations.

## Background

### What ICS and OT actually are

**Operational Technology (OT)** is hardware and software that **monitors or controls physical
equipment and processes**. Contrast it with **IT**, which processes **information** -- email, databases,
web apps. When a thermostat decides a furnace is too hot and closes a gas valve, that is OT. When
payroll runs, that is IT.

**Industrial Control Systems (ICS)** is the umbrella term for the control systems used in industry.
The pieces you need to recognise:

- **PLC (Programmable Logic Controller)** -- a ruggedised industrial computer that reads sensors and
  drives actuators according to a control program (often written in **ladder logic**). The workhorse
  of the factory floor. It runs a tiny real-time loop, over and over, forever.
- **RTU (Remote Terminal Unit)** -- like a PLC but built for remote, unmanned sites (a pipeline valve
  station, a remote substation) and for talking back over long-distance links.
- **HMI (Human-Machine Interface)** -- the operator's screen: the graphical mimic of the plant with
  live values, buttons, and alarms. Where a human watches and intervenes.
- **SCADA (Supervisory Control and Data Acquisition)** -- a system for **supervising many sites from a
  central place**. SCADA gathers data from distributed PLCs/RTUs and presents it to operators; think
  water utility with pumping stations across a county.
- **DCS (Distributed Control System)** -- a control system for a **single large plant** (a refinery, a
  power station) where control is distributed across many controllers but managed as one. Roughly:
  SCADA is *wide* (many sites, supervisory), DCS is *deep* (one plant, tight control).
- **Historian** -- a time-series database that records every process value over time, for operations,
  troubleshooting, and compliance.
- **Sensors and actuators** -- the physical edge. A **sensor** turns a physical quantity (level,
  pressure, temperature, flow) into a signal; an **actuator** turns a control signal into physical
  motion (open a valve, start a motor). A **safety instrumented system (SIS)** is a special, separate
  controller whose only job is to bring the process to a safe state if something goes dangerously
  wrong -- it is the last line of defence against an explosion or a flood.

Where you find all this: **electricity** (generation, substations, the grid), **water and
wastewater** (treatment, pumping), **oil and gas** (pipelines, refineries), **manufacturing**
(assembly lines, robotics), **transport** (rail signalling, traffic systems), and **building
management** (HVAC, elevators).

### The priority inversion: why OT security is not IT security

IT security is usually taught around the **CIA triad** (Module 01): **C**onfidentiality,
**I**ntegrity, **A**vailability -- in that order of instinct. OT flips it, and adds **safety** on top:

```
   IT instinct                 OT reality
   -----------                 ----------
   Confidentiality  (1st)      Safety          (0th -- people must not be hurt)
   Integrity        (2nd)      Availability    (1st -- the process must not stop)
   Availability     (3rd)      Integrity       (2nd -- values must be trustworthy)
                               Confidentiality (3rd -- the data is often not secret)
```

Consequences that trip up IT practitioners every time:

- **You often cannot patch on demand.** A turbine controller may run 24/7 for a year between planned
  maintenance windows. Taking it down to apply a patch can cost millions or destabilise a grid. Many
  systems also run software the vendor no longer supports.
- **You often cannot scan aggressively.** A plain Nmap SYN scan or a vulnerability scanner has crashed
  real PLCs, because the devices were never built to tolerate unexpected traffic. In OT, a scan can be
  an outage.
- **Uptime is measured in years.** A 15- or 25-year service life is normal. The control system
  installed when the plant was built may still be running -- Windows XP HMIs and serial links included.
- **Safety overrides security.** A security control that could ever prevent an operator from performing
  an emergency shutdown is the wrong control. Availability and safety win.

### The Purdue model and IT/OT convergence

The **Purdue Enterprise Reference Architecture** gives OT networks a layered structure that defenders
still use to reason about segmentation:

```
   Level 5   Enterprise network (internet-facing: ERP, email)        } IT
   Level 4   Business / site logistics (scheduling, MES front-end)   }
   --------  Industrial DMZ (IDMZ): the controlled boundary ---------  <-- key control
   Level 3   Site operations (historian, patch servers, domain)      }
   Level 2   Supervisory control (SCADA servers, HMIs)               } OT
   Level 1   Basic control (PLCs, RTUs, controllers)                 }
   Level 0   The physical process (sensors, actuators, the plant)    }
   (Safety instrumented systems sit alongside, kept separate)
```

The design intent is simple: **traffic should flow between adjacent levels through controlled points,
never straight from the internet to a PLC.** The **Industrial DMZ** between Levels 3 and 4 is the
single most important boundary -- it stops IT and OT from touching directly.

**IT/OT convergence** is the trend that erodes this. Businesses want live production data in the
cloud, remote vendor support, and predictive-maintenance analytics -- all of which punch holes
between the IT and OT worlds that used to be air-gapped (or nearly so). Convergence delivers real value,
but every new connection is a new path an attacker can follow from a phished office laptop (Level 4/5)
down toward a controller (Level 1). The classic breach pattern is **IT-first**: compromise the
corporate network, then pivot across a weak boundary into OT.

### ICS protocols and their missing authentication

The protocols that controllers speak were designed in the 1970s-1990s for **reliability on trusted,
isolated networks** -- not for a hostile internet. Most, in their classic form, have **no
authentication, no encryption, and no integrity checking**. If you can reach the device and speak the
protocol, the device obeys.

| Protocol | Typical use | Classic security posture |
|---|---|---|
| **Modbus** (TCP/502, or serial RTU) | The lingua franca of simple PLCs | No auth, no encryption. Read/write any register or coil. |
| **DNP3** | Electric and water utilities (SCADA) | Originally no auth; *Secure Authentication* exists but is unevenly deployed. |
| **EtherNet/IP (CIP)** | Manufacturing (Rockwell/Allen-Bradley) | Historically unauthenticated; CIP Security is an add-on. |
| **PROFINET** | Manufacturing (Siemens) | Real-time Ethernet; historically unauthenticated. |
| **OPC UA** | Modern integration / historians | **Designed with security**: can do authentication, signing, and encryption -- *if configured*. |

The lesson is not that these protocols are "bad" -- they were right for their time. The lesson is that
**the installed base is enormous, long-lived, and mostly unauthenticated**, so the defence has to come
from the **network and architecture around the device**, not from the device's own login prompt. The
lab drives this home with **Modbus**: you will read and write a controller's process values without
ever being asked for a credential.

### Threat landscape (awareness level -- case studies, not playbooks)

These landmark incidents are worth knowing as a defender. Each is summarised at a high level only.

- **Stuxnet (discovered 2010).** Highly sophisticated malware that targeted specific Siemens PLCs
  driving uranium-enrichment centrifuges. It crossed an air gap (via removable media), manipulated the
  control logic to damage equipment, and **replayed normal readings to operators so the plant looked
  healthy**. Lesson: air gaps are not absolute, and integrity of what operators *see* matters.
- **Industroyer / CRASHOVERRIDE (2016, Ukraine).** Malware purpose-built to speak grid protocols
  (including IEC 60870-5-101/104 and others) and operate substation breakers directly, causing a power
  outage. Lesson: adversaries will invest in **protocol-native** tooling for high-value targets.
- **TRITON / TRISIS (2017).** Malware that targeted a **safety instrumented system** (Triconex),
  the controller that is supposed to prevent disasters. An attack on the SIS threatens human safety
  directly. Lesson: safety systems are targets too, and must be rigorously isolated.
- **Pipeline and utility disruptions (e.g. 2021).** A major fuel pipeline halted operations after a
  ransomware incident on its **IT/business** systems -- the OT was shut down precautionarily.
  Lesson: you do not have to touch a PLC to stop a physical process; hitting the business side can be
  enough, which is why the IT/OT boundary matters so much.

The pattern across all of them: **impact is physical**, and the path in is often an ordinary IT
compromise that reaches OT because the boundary was weak.

### Frameworks and standards

- **IEC 62443** -- the primary international standard family for **industrial automation and control
  system (IACS) security**. Its signature ideas are **zones and conduits** (group assets into security
  zones; allow traffic only through defined, controlled conduits) and **security levels (SL)** that
  set how strong a zone's protections must be.
- **NIST SP 800-82** -- *Guide to Operational Technology (OT) Security*. The practical US-government
  reference for securing ICS, including how to adapt ordinary IT controls to OT's constraints.
- **ICS Cyber Kill Chain** (SANS) -- a two-stage model of an ICS attack: **Stage 1** is a conventional
  IT intrusion and foothold; **Stage 2** is the ICS-specific work (develop, test, and deliver an effect
  on the physical process). It explains why defenders get a second chance to catch an adversary after
  the IT breach but before physical impact.
- **MITRE ATT&CK for ICS** -- a knowledge base of adversary **tactics and techniques specific to ICS**
  (e.g. *Unauthorized Command Message*, *Modify Parameter*, *Loss of Safety*). Useful for mapping what
  you observe to known behaviour and for planning detections.

## Technique walkthroughs

The lab techniques are presented here from the **defender's** point of view: understanding exactly how
trivially a classic protocol obeys is what justifies the architecture you will build around it.

### 1. Reading a controller with no credentials (Modbus FC 3/4)

**What:** Modbus organises a device's data into four tables -- **coils** (1-bit, read/write),
**discrete inputs** (1-bit, read-only), **input registers** (16-bit, read-only sensors), and
**holding registers** (16-bit, read/write setpoints/config). A client reads holding registers with
**function code 03** and input registers with **function code 04**.

**Why it works:** the request carries a transaction id, a unit id, the function code, a start address,
and a quantity -- and **nothing that identifies or authorises the caller**. The device answers anyone.

**Command (local simulator only):**

```bash
python3 client.py read-holding 0 10      # 10 holding registers from address 0
python3 client.py read-input 0 10        # 10 input registers (the "sensors")
```

**Expected output:** a Python list of 16-bit integers, e.g. `[3073, 515, 0, ...]`, returned instantly
with no login. That is the whole point: on classic Modbus, read access is open to anyone who can reach
the port.

### 2. Recovering data packed into registers

**What:** registers are just 16-bit numbers, but devices often pack **text** into them (device names,
tags). Two ASCII bytes fit in one register.

**Why it works:** there is no access control on the holding registers, so any stored string is readable;
you just have to unpack the bytes. `0x5345` -> `0x53 0x45` -> `"SE"`.

**Command:**

```bash
python3 client.py decode-marker 100 24   # read 24 regs at 100 and ASCII-decode
```

**Expected output:** the decoded marker string. The lab uses this to make "I can read whatever I want"
concrete and gradeable.

### 3. Writing a setpoint and changing the process (Modbus FC 6)

**What:** **function code 06** writes a single holding register; **FC 16** writes many. Writing a
setpoint is a legitimate everyday control action -- and on classic Modbus it is unauthenticated.

**Why it works:** the write request is structurally identical to a read -- address, value, no
credential. The device applies it. In the simulator, driving the pump-speed setpoint into an unsafe
range makes the (simulated) tank overflow and latches an alarm, demonstrating that a single
unauthenticated write has **physical meaning**.

**Command:**

```bash
python3 client.py write-register 40 90   # overspeed the pump setpoint -- NO AUTH
python3 client.py read-input 0 10        # watch tank level + alarm change
```

**Expected output:** the write is accepted; a re-read shows the tank level and alarm registers have
changed, and the container log prints a SIMULATED overflow alarm. On a real plant this class of action
is exactly what *Unauthorized Command Message* / *Modify Parameter* (ATT&CK for ICS) describe.

### 4. Reading ICS traffic off the wire

**What:** because the protocols are plaintext, a packet capture reveals **every command and value**.
A defender uses this to monitor for commands that should never occur (writes from the wrong host,
out-of-range setpoints).

**Why it works:** no encryption means the function code, register, and value are all in clear text in
the TCP payload after the 7-byte **MBAP** header.

**Command:**

```bash
python3 -I pcap_read.py modbus_capture.pcap     # stdlib dissector
tshark -r modbus_capture.pcap -O modbus         # if Wireshark is installed
```

**Expected output:** a list of PDUs showing reads (FC 3) and **writes** (FC 6 to a register, FC 5 to a
coil), the exact register and value written, and -- tellingly -- **no authentication anywhere**. This is
the raw material of OT-aware detection.

## Tools reference

| Tool | What it does | One-line example (local lab only) |
|---|---|---|
| `client.py` (pymodbus) | Read/write Modbus coils and registers | `python3 client.py read-holding 0 10` |
| `server.py` (pymodbus) | The benign PLC simulator you target | `docker compose up -d --build` |
| `pcap_read.py` (stdlib) | Dissect Modbus PDUs from a pcap | `python3 -I pcap_read.py modbus_capture.pcap` |
| `tshark` / Wireshark | Full protocol dissection of captures | `tshark -r modbus_capture.pcap -O modbus` |
| `pymodbus` (library) | Python Modbus client/server toolkit | `pip install pymodbus==3.6.9` |

Beyond the lab, defenders should *know the names of* (not necessarily run): **passive OT monitoring
platforms** (e.g. network sensors that fingerprint ICS assets and baseline normal traffic), and the
**MITRE ATT&CK for ICS** matrix for mapping observed behaviour.

## Common pitfalls

- **Treating OT like IT.** Running an aggressive port scan or an IT vulnerability scanner against live
  OT can crash controllers. In OT, "just scan it" can mean "cause an outage." Use **passive** methods
  and vendor-approved tooling.
- **Assuming an air gap exists.** "It's not connected to the internet" is almost always wishful; USB
  drives, vendor laptops, maintenance modems, and quiet IT/OT links bridge the gap. Stuxnet crossed one.
- **Patching reflexively.** You cannot reboot a running turbine to apply an update. Compensating
  controls (segmentation, monitoring) often matter more than the patch itself, and patching happens in
  planned maintenance windows.
- **Confusing SCADA, DCS, and PLC.** A PLC is a controller; SCADA supervises many sites; a DCS controls
  one plant. Using them interchangeably signals you do not understand the architecture.
- **Forgetting safety systems are separate.** The SIS exists to make the process safe independently of
  the control system. Attacks on it (TRITON) are uniquely dangerous, and it must be isolated.
- **Reading `off-by-one` register addresses.** Vendor docs sometimes number registers from 1 and prefix
  by table (40001 = holding register 0). Mis-mapping addresses is the classic ICS beginner error.

## Detection and mitigation

Because the devices themselves usually cannot authenticate, **OT defence is architecture-first**. The
goal is to make sure an attacker who lands on the IT side can never simply reach a controller, and that
if they do, the command is seen.

**1. Segment the network into Purdue zones and conduits (IEC 62443).**
Group assets into **security zones** by function and criticality; allow traffic only through defined
**conduits** with explicit, least-privilege rules. There must be **no direct path** from the enterprise
network (Level 4/5) to control devices (Level 1). The **Industrial DMZ** between IT and OT is
mandatory: IT and OT never talk directly -- they talk to brokers in the IDMZ.

**2. Never expose OT to the internet, and broker all remote access.**
No PLC, HMI, or historian should be directly reachable from the internet (search engines like Shodan
constantly catalogue those that are). Remote vendor and engineer access goes through a **jump host /
bastion in the IDMZ**, with MFA, session recording, time-boxed access, and full logging -- never a
modem or a VPN that drops straight into the control LAN.

**3. Deploy OT-aware, mostly passive monitoring.**
Use sensors that **passively** read a SPAN/mirror port and understand ICS protocols. They can
**fingerprint every asset**, baseline normal traffic, and alarm on anomalies: a **write command from a
host that only ever reads**, a setpoint outside safe bounds, a new device, a controller stop/program
download, or an unexpected firmware change. Because classic ICS protocols are plaintext, passive
monitoring is both safe (it injects nothing) and highly effective. Map detections to **MITRE ATT&CK for
ICS** (e.g. *Unauthorized Command Message*, *Modify Parameter*, *Loss of Safety*).

**4. Enforce allowlisting and least privilege at the conduits.**
At the firewalls/data diodes between zones, allow **only** the specific protocols, hosts, and
directions that are required -- deny everything else. A **data diode** (hardware one-way link) is ideal
for getting historian data *out* of OT to IT while making it physically impossible to send commands
*in*. On HMI/engineering workstations, use **application allowlisting** so only approved software runs.

**5. Protect and isolate safety instrumented systems.**
Keep the SIS on its own network, separate from the basic process control system, with the tightest
controls. Keep engineering/programming interfaces (the key switch that puts a controller in
"program" mode) physically secured and logged.

**6. Patch and maintain deliberately, with compensating controls.**
Patch during planned **maintenance windows**, after vendor validation, prioritised by exposure and
exploitability. Where a system genuinely cannot be patched (legacy, unsupported), rely on
**compensating controls** -- tighter segmentation, stricter monitoring, removed network paths -- and
document the accepted risk (links to Module 33, Risk Management).

**7. Physical security and media control.**
Lock cabinets and control rooms; control who can touch a device or its key switch. Govern **removable
media** strictly (sanctioned, scanned USB only) and control vendor laptops -- these are the classic
air-gap-crossing paths. Physical access is logical access in OT.

**8. Plan and rehearse OT incident response.**
Have an IR plan that includes **safe shutdown** procedures, OT-literate responders, offline backups of
controller logic and configurations, and the understanding that **safety and restoration of the process
come before forensic tidiness**. Exercise it; the response to an OT incident is not the same as to an
IT one.

## Key takeaways

- **OT controls physical processes; its priorities are inverted from IT**: safety and availability
  first, confidentiality usually last. Design every control around that.
- **PLC/RTU/HMI/SCADA/DCS/historian/SIS** are the building blocks -- know what each does and that SCADA
  is *wide* while a DCS is *deep*.
- **Classic ICS protocols (Modbus, DNP3, EtherNet/IP, PROFINET) have no authentication.** The lab
  proves it: you read and write a controller with zero credentials. OPC UA is the modern,
  security-capable exception -- when configured.
- **The Purdue model + IEC 62443 zones/conduits + an Industrial DMZ** are the backbone of OT defence,
  because the devices cannot defend themselves. **IT/OT convergence** is where that backbone gets
  eroded, and where most real intrusions pivot through.
- **Landmark incidents (Stuxnet, Industroyer, TRITON, pipeline shutdowns)** show the impact is physical
  and the entry is often an ordinary IT compromise -- which is why the boundary and OT-aware monitoring
  matter so much.
- **Never treat OT like IT**: no aggressive scanning, no reflexive patching, no direct internet
  exposure, and never against equipment you do not own.

## Further reading

- NIST SP 800-82 Rev. 3 -- *Guide to Operational Technology (OT) Security* (public).
- IEC 62443 series -- *Security for industrial automation and control systems* (standard overview;
  zones and conduits, security levels).
- CISA ICS resources and advisories -- `https://www.cisa.gov/topics/industrial-control-systems`.
- SANS -- *The Industrial Control System Cyber Kill Chain* (white paper).
- MITRE ATT&CK for ICS -- `https://attack.mitre.org/matrices/ics/` (tactics and techniques, e.g.
  T0855 *Unauthorized Command Message*, T0836 *Modify Parameter*, T0880 *Loss of Safety*).
- Modbus Organization -- *Modbus Application Protocol Specification* and *Modbus Messaging on TCP/IP*
  (public protocol specs; explain MBAP header and function codes).
- MITRE ATT&CK for ICS software/group entries for **Stuxnet**, **Industroyer/CRASHOVERRIDE**, and
  **TRITON/TRISIS** (awareness-level references).
