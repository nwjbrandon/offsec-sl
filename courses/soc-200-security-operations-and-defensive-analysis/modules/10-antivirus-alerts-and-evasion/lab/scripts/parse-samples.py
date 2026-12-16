#!/usr/bin/env python3
"""parse-samples.py - SOC-200 Module 10 (Track B reader).

Cross-platform reader for the synthetic Windows Event XML in ../samples/ (Python 3,
standard library only - runs on Linux/macOS/WSL without a Windows box). The samples
are in the same <Event><System/><EventData/></Event> shape that Get-WinEvent and
wevtutil emit, so what you learn here transfers directly to Track A.

Usage:
    python3 parse-samples.py ../samples/defender.xml
    python3 parse-samples.py ../samples/defender.xml --id 1116
    python3 parse-samples.py ../samples/defender.xml --id 1116 --full
    python3 parse-samples.py ../samples/defender.xml --where "Detection Source=AMSI" --full
    python3 parse-samples.py ../samples/*.xml            # merge + sort chronologically

Flags:
    --id N                 only events with EventID == N
    --where "Field=Value"  only events whose EventData field contains Value (case-insensitive)
    --full                 print every EventData field, not just the summary line
"""
import argparse
import glob
import sys
import xml.etree.ElementTree as ET


def strip_ns(tag):
    return tag.split('}', 1)[1] if '}' in tag else tag


def parse_file(path):
    """Yield dict per <Event>: System fields flattened + EventData name->value."""
    events = []
    try:
        root = ET.parse(path).getroot()
    except ET.ParseError as e:
        sys.stderr.write(f"[!] {path}: XML parse error: {e}\n")
        return events
    for ev in root.iter():
        if strip_ns(ev.tag) != 'Event':
            continue
        rec = {'_file': path}
        for child in ev:
            name = strip_ns(child.tag)
            if name == 'System':
                for s in child:
                    sn = strip_ns(s.tag)
                    if sn == 'Provider':
                        rec['Provider'] = s.get('Name', '')
                    elif sn == 'TimeCreated':
                        rec['Time'] = s.get('SystemTime', '')
                    elif sn == 'EventID':
                        rec['EventID'] = (s.text or '').strip()
                    else:
                        rec[sn] = (s.text or '').strip()
            elif name == 'EventData':
                for d in child:
                    dn = d.get('Name', strip_ns(d.tag))
                    rec[dn] = (d.text or '').strip()
        events.append(rec)
    return events


def summary(rec):
    eid = rec.get('EventID', '?')
    t = rec.get('Time', '')
    # pick a few high-signal fields if present
    bits = []
    for k in ('Threat Name', 'Detection Source', 'Path', 'Action Name',
              'Feature Name', 'New Value', 'Blocked Setting', 'ScriptBlockText',
              'Current Signature Version', 'Status'):
        if rec.get(k):
            v = rec[k]
            if len(v) > 90:
                v = v[:87] + '...'
            bits.append(f"{k}={v}")
    return f"[{t}] EID={eid:<5} " + "  ".join(bits)


def main():
    ap = argparse.ArgumentParser(description="Read SOC-200 M10 synthetic Defender/PowerShell samples.")
    ap.add_argument('paths', nargs='+', help='one or more sample XML files (globs OK)')
    ap.add_argument('--id', type=int, help='filter by EventID')
    ap.add_argument('--where', help='"Field=Value" substring filter (case-insensitive)')
    ap.add_argument('--full', action='store_true', help='print all EventData fields')
    args = ap.parse_args()

    files = []
    for p in args.paths:
        files.extend(glob.glob(p) or [p])

    events = []
    for f in files:
        events.extend(parse_file(f))

    if args.id is not None:
        events = [e for e in events if e.get('EventID') == str(args.id)]
    if args.where:
        if '=' not in args.where:
            sys.exit('--where needs the form "Field=Value"')
        fld, val = args.where.split('=', 1)
        fld, val = fld.strip(), val.strip().lower()
        events = [e for e in events if val in str(e.get(fld, '')).lower()]

    events.sort(key=lambda e: e.get('Time', ''))

    if not events:
        print('(no matching events)')
        return

    for e in events:
        print(summary(e))
        if args.full:
            for k in sorted(e):
                if k in ('_file', 'Time', 'EventID'):
                    continue
                print(f"    {k:28} {e[k]}")
            print()
    print(f"\n[{len(events)} event(s)]")


if __name__ == '__main__':
    main()
