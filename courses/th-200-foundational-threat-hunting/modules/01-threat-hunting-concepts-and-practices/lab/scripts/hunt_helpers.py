#!/usr/bin/env python3
"""Read-only hunt helpers for TH-200 Module 01.

These are *analysis* helpers: they only read the synthetic logs in ../telemetry and
print statistics. They ship no detection logic you could not write by hand in grep/awk
or a SIEM; they exist so you can confirm a hypothesis quickly and see the maths behind
"beacon regularity".

Subcommands:
  parents  <process_creation.log>   list parent -> child image pairs, flagging the
                                     anomalous "Office app spawns a script host/shell"
  beacons  <network_conn.log>        rank each (orig_h -> resp_h:port) channel by the
                                     coefficient of variation (cv) of its inter-arrival
                                     times; low cv + many events = possible beacon

Usage:
  python3 -I hunt_helpers.py parents ../telemetry/process_creation.log
  python3 -I hunt_helpers.py beacons ../telemetry/network_conn.log

Tested with CPython 3.12.7 (standard library only).
"""
import sys
from datetime import datetime

SHELLS = ("powershell.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe")
OFFICE = ("WINWORD.EXE", "EXCEL.EXE", "POWERPNT.EXE", "OUTLOOK.EXE")


def read_tsv(path):
    fields, rows = None, []
    with open(path) as f:
        for line in f:
            line = line.rstrip("\n")
            if line.startswith("#fields"):
                fields = line.split("\t")[1:]
            elif line.startswith("#") or not line:
                continue
            else:
                rows.append(dict(zip(fields, line.split("\t"))))
    return rows


def base(path):
    return path.rsplit("\\", 1)[-1].rsplit("/", 1)[-1]


def cmd_parents(path):
    rows = read_tsv(path)
    print(f"{'host':12} {'parent':14} -> {'child':16} {'flag'}")
    for r in rows:
        p, c = base(r["parent_image"]), base(r["image"])
        flag = ""
        if p.upper() in OFFICE and c.lower() in SHELLS:
            flag = "<== ANOMALY: Office app spawned a shell/script host"
        if flag:
            print(f"{r['host']:12} {p:14} -> {c:16} {flag}")
    print("(only flagged rows shown; drop the 'if flag' test to list every pair)")


def cmd_beacons(path):
    rows = read_tsv(path)
    chans = {}
    for r in rows:
        key = (r["orig_h"], r["resp_h"], r["resp_p"], r["service"])
        ts = datetime.strptime(r["ts"], "%Y-%m-%dT%H:%M:%SZ").timestamp()
        chans.setdefault(key, []).append(ts)
    print(f"{'count':>5} {'mean_s':>8} {'cv':>7}  {'orig_h':14} {'resp_h':16} {'port':>5} {'svc':5} verdict")
    out = []
    for (o, d, p, svc), times in chans.items():
        if len(times) < 4:
            continue
        times.sort()
        gaps = [b - a for a, b in zip(times, times[1:])]
        mean = sum(gaps) / len(gaps)
        if mean == 0:
            continue
        var = sum((g - mean) ** 2 for g in gaps) / len(gaps)
        cv = (var ** 0.5) / mean
        verdict = "BEACON?" if cv < 0.1 else "irregular"
        if svc == "ntp":
            verdict = "periodic-but-known(ntp)"
        out.append((cv, len(times), mean, o, d, p, svc, verdict))
    for cv, n, mean, o, d, p, svc, verdict in sorted(out):
        print(f"{n:5d} {mean:8.1f} {cv:7.3f}  {o:14} {d:16} {p:>5} {svc:5} {verdict}")


def main():
    if len(sys.argv) != 3 or sys.argv[1] not in ("parents", "beacons"):
        print(__doc__)
        sys.exit(2)
    {"parents": cmd_parents, "beacons": cmd_beacons}[sys.argv[1]](sys.argv[2])


if __name__ == "__main__":
    main()
