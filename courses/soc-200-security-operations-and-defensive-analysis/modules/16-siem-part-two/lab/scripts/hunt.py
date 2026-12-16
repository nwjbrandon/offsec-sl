#!/usr/bin/env python3
"""
hunt.py - SOC-200 Module 16 offline hunting / detection harness.

READ-ONLY. Runs the module's detection hunts directly over the synthetic NDJSON
dataset (../data/events.ndjson) so every stage's detection can "fire" WITHOUT a
running SIEM. Each hunt mirrors a KQL/EQL rule you would build in Kibana; the
answer key cross-references these by name. The tool never modifies the data and
contacts nothing.

Usage:
  python3 -I hunt.py                      # run every hunt against ../data/events.ndjson
  python3 -I hunt.py --only beacon        # run one hunt
  python3 -I hunt.py path/to/events.ndjson
  python3 -I hunt.py --list               # list hunt names

Hunts (one per kill-chain stage; see ../README.md exercises and ../../answers/):
  office-spawn  encoded-ps  beacon  persistence  lsass  ad-enum
  lateral  linux-pivot  kerberoast  dcsync  ad-persist  exfil
"""
import json
import math
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT = os.path.normpath(os.path.join(HERE, "..", "data", "events.ndjson"))


def load(path):
    out = []
    with open(path) as fh:
        for line in fh:
            line = line.strip()
            if line:
                out.append(json.loads(line))
    return out


def g(d, dotted, default=None):
    cur = d
    for p in dotted.split("."):
        if isinstance(cur, dict) and p in cur:
            cur = cur[p]
        else:
            return default
    return cur


def ds(d):
    return g(d, "event.dataset", "")


def show(title, rows, limit=6):
    print(f"\n=== {title} ===")
    if not rows:
        print("  (no hits)")
        return
    print(f"  {len(rows)} hit(s). sample:")
    for r in rows[:limit]:
        print("   -", r)


# --------------------------------------------------------------------------
# HUNTS
# --------------------------------------------------------------------------
def h_office_spawn(ev):
    off = {"WINWORD.EXE", "EXCEL.EXE", "OUTLOOK.EXE", "POWERPNT.EXE"}
    child = {"powershell.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe"}
    hits = []
    for d in ev:
        if ds(d) == "windows.sysmon" and g(d, "event.code") == "1":
            if g(d, "process.parent.name") in off and g(d, "process.name") in child:
                hits.append(f"{d['@timestamp']} {g(d,'host.name')} "
                            f"{g(d,'process.parent.name')}->{g(d,'process.name')} "
                            f"user={g(d,'user.name')}")
    return hits


def h_encoded_ps(ev):
    hits = []
    for d in ev:
        cl = (g(d, "process.command_line") or "").lower()
        if g(d, "process.name") == "powershell.exe" and ("-enc" in cl or "hidden" in cl):
            hits.append(f"{d['@timestamp']} {g(d,'host.name')} {g(d,'process.command_line')}")
    return hits


def h_beacon(ev):
    # group zeek.conn by (src,dst,port); flag low inter-arrival CV over many conns,
    # excluding known-periodic services (NTP). Mirrors the Module 11 statistic.
    chans = {}
    for d in ev:
        if ds(d) == "zeek.conn" and g(d, "network.transport") in ("tcp", "udp"):
            key = (g(d, "source.ip"), g(d, "destination.ip"), g(d, "destination.port"),
                   g(d, "network.protocol"))
            chans.setdefault(key, []).append(_epoch(d["@timestamp"]))
    hits = []
    for (src, dst, port, svc), times in chans.items():
        if len(times) < 8:
            continue
        times.sort()
        gaps = [b - a for a, b in zip(times, times[1:])]
        mean = sum(gaps) / len(gaps)
        if mean == 0:
            continue
        var = sum((x - mean) ** 2 for x in gaps) / len(gaps)
        cv = math.sqrt(var) / mean
        tag = "periodic-known(ntp)" if svc == "ntp" else ("BEACON?" if cv < 0.2 else "irregular")
        if cv < 0.2:
            hits.append(f"{src}->{dst}:{port} svc={svc} n={len(times)} "
                        f"mean={mean:.1f}s cv={cv:.3f} [{tag}]")
    return hits


def h_persistence(ev):
    hits = []
    for d in ev:
        if ds(d) == "windows.sysmon" and g(d, "event.code") == "13":
            if r"CurrentVersion\Run" in (g(d, "registry.path") or ""):
                hits.append(f"{d['@timestamp']} RUNKEY {g(d,'registry.path')} = {g(d,'registry.value')}")
        if (g(d, "process.name") == "schtasks.exe"
                and "/create" in (g(d, "process.command_line") or "")):
            hits.append(f"{d['@timestamp']} SCHTASKS {g(d,'process.command_line')}")
        if g(d, "event.code") == "4698":
            hits.append(f"{d['@timestamp']} 4698 task={g(d,'task.name')} by {g(d,'user.name')}")
    return hits


def h_lsass(ev):
    hits = []
    for d in ev:
        if ds(d) == "windows.sysmon" and g(d, "event.code") == "10":
            if g(d, "process.target.name") == "lsass.exe":
                hits.append(f"{d['@timestamp']} {g(d,'host.name')} "
                            f"{g(d,'process.name')} -> lsass.exe "
                            f"access={g(d,'process.granted_access')} "
                            f"trace={g(d,'process.call_trace')}")
    return hits


def h_ad_enum(ev):
    hits = []
    cmds = []
    burst = 0
    for d in ev:
        cl = g(d, "process.command_line") or ""
        if 'net group "Domain Admins"' in cl or cl.startswith("nltest") or "net user /domain" in cl:
            cmds.append(f"{d['@timestamp']} {g(d,'host.name')} {cl}")
        if (g(d, "event.code") == "4662" and g(d, "accesses") == "Read Property"
                and "MachineAccountQuota" in (g(d, "properties") or "")):
            burst += 1
    hits.extend(cmds)
    if burst:
        hits.append(f"4662 LDAP directory-read burst on DC01: {burst} events from a single principal")
    return hits


def h_lateral(ev):
    hits = []
    for d in ev:
        if (g(d, "event.code") == "4624" and g(d, "winlog.logon.type") == 3
                and g(d, "authentication.package") == "NTLM"):
            hits.append(f"{d['@timestamp']} {g(d,'host.name')} NTLM type-3 logon "
                        f"{g(d,'user.name')} from {g(d,'source.ip')}")
        if g(d, "event.code") == "7045":
            hits.append(f"{d['@timestamp']} {g(d,'host.name')} 7045 service install "
                        f"{g(d,'service.name')} ({g(d,'service.image_path')}) from {g(d,'source.ip')}")
    return hits


def h_linux_pivot(ev):
    hits = []
    for d in ev:
        if ds(d) != "linux.auth":
            continue
        src = g(d, "source.ip") or ""
        if (g(d, "event.action") == "ssh_login" and g(d, "event.outcome") == "success"
                and src.startswith("10.")):
            hits.append(f"{d['@timestamp']} {g(d,'host.name')} ssh success "
                        f"{g(d,'user.name')} from {src}")
        if g(d, "event.action") == "sudo" and "/etc/shadow" in (g(d, "message") or ""):
            hits.append(f"{d['@timestamp']} {g(d,'host.name')} sudo -> {g(d,'message')}")
    return hits


def h_kerberoast(ev):
    hits = []
    for d in ev:
        if g(d, "event.code") == "4769" and g(d, "kerberos.ticket_encryption") == "0x17":
            hits.append(f"{d['@timestamp']} TGS(RC4) {g(d,'service.name')} "
                        f"by {g(d,'user.name')} from {g(d,'source.ip')}")
    return hits


def h_dcsync(ev):
    repl = ("Get-Changes", "1131f6aa", "1131f6ad")
    hits = []
    for d in ev:
        if g(d, "event.code") == "4662" and g(d, "accesses") == "Control Access":
            blob = (g(d, "properties") or "") + (g(d, "object.guid") or "")
            if any(k in blob for k in repl):
                hits.append(f"{d['@timestamp']} DCSYNC {g(d,'user.name')} from "
                            f"{g(d,'source.ip')} prop={g(d,'properties')}")
    return hits


def h_ad_persist(ev):
    hits = []
    for d in ev:
        if g(d, "event.code") == "4720":
            hits.append(f"{d['@timestamp']} 4720 create account {g(d,'user.name')} "
                        f"by {g(d,'subject.user')}")
        if g(d, "event.code") == "4728" and g(d, "group.name") == "Domain Admins":
            hits.append(f"{d['@timestamp']} 4728 {g(d,'user.name')} added to Domain Admins "
                        f"by {g(d,'subject.user')}")
    return hits


def h_exfil(ev):
    hits = []
    for d in ev:
        if ds(d) == "zeek.conn" and (g(d, "source.bytes") or 0) > 5_000_000:
            hits.append(f"{d['@timestamp']} large egress {g(d,'source.ip')}->"
                        f"{g(d,'destination.ip')}:{g(d,'destination.port')} "
                        f"orig_bytes={g(d,'source.bytes'):,}")
    # DNS exfil: many high-entropy labels to one parent, TXT
    parents = {}
    for d in ev:
        if ds(d) == "zeek.dns" and g(d, "dns.question.type") == "TXT":
            q = g(d, "dns.question.name") or ""
            label = q.split(".")[0]
            parent = ".".join(q.split(".")[1:])
            ent = _entropy(label)
            parents.setdefault(parent, []).append(ent)
    for parent, ents in parents.items():
        if len(ents) >= 10 and (sum(ents) / len(ents)) >= 3.5:
            hits.append(f"DNS exfil? parent={parent} TXT_queries={len(ents)} "
                        f"avg_label_entropy={sum(ents)/len(ents):.2f}")
    return hits


def _epoch(iso_s):
    import calendar
    import time
    return calendar.timegm(time.strptime(iso_s[:19], "%Y-%m-%dT%H:%M:%S"))


def _entropy(s):
    if not s:
        return 0.0
    c = {}
    for ch in s:
        c[ch] = c.get(ch, 0) + 1
    n = len(s)
    return -sum((v / n) * math.log2(v / n) for v in c.values())


HUNTS = [
    ("office-spawn", "Stage 1-2: Office app spawning a shell", h_office_spawn),
    ("encoded-ps", "Stage 2: encoded / hidden PowerShell", h_encoded_ps),
    ("beacon", "Stage 3: C2 beacon (low inter-arrival CV)", h_beacon),
    ("persistence", "Stage 4: Run key / scheduled task", h_persistence),
    ("lsass", "Stage 5: LSASS credential access", h_lsass),
    ("ad-enum", "Stage 6: AD enumeration (net / LDAP burst)", h_ad_enum),
    ("lateral", "Stage 7: NTLM lateral movement + service install", h_lateral),
    ("linux-pivot", "Stage 7: Linux SSH pivot + sudo shadow read", h_linux_pivot),
    ("kerberoast", "Stage 8: Kerberoasting (4769 RC4)", h_kerberoast),
    ("dcsync", "Stage 8: DCSync replication access", h_dcsync),
    ("ad-persist", "Stage 9: account create + Domain Admins add", h_ad_persist),
    ("exfil", "Stage 10: bulk egress + DNS exfil", h_exfil),
]


def main(argv):
    path = DEFAULT
    only = None
    for a in argv:
        if a == "--list":
            for name, desc, _ in HUNTS:
                print(f"{name:14s} {desc}")
            return 0
        if a.startswith("--only"):
            only = argv[argv.index(a) + 1] if "=" not in a else a.split("=", 1)[1]
        elif not a.startswith("--") and a != only:
            path = a
    if not os.path.exists(path):
        print(f"dataset not found: {path}\n"
              f"run:  python3 -I gen_intrusion_logs.py   (writes ../data/events.ndjson)")
        return 1
    ev = load(path)
    print(f"loaded {len(ev)} events from {path}")
    for name, desc, fn in HUNTS:
        if only and name != only:
            continue
        show(f"[{name}] {desc}", fn(ev))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
