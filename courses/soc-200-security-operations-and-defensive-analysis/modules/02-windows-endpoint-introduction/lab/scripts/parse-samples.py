#!/usr/bin/env python3
"""
parse-samples.py  -  SOC-200 Module 02 sample-log reader (cross-platform, stdlib only)

Reads the synthetic Windows Event XML samples in ../samples/ so you can do every
"find and explain the event" exercise on Linux/macOS without a Windows VM. On a real
Windows host you would use Get-WinEvent instead (see query-events.ps1); this tool
mirrors how that cmdlet exposes events: each event becomes an ID plus a flat dict of
its EventData fields.

Examples
  # list every event, newest first, as one-line summaries
  python3 parse-samples.py ../samples/security.xml

  # only process-creation (Security 4688) events, full fields
  python3 parse-samples.py ../samples/security.xml --id 4688 --full

  # Sysmon: everything caused by one ProcessGuid (the timeline join)
  python3 parse-samples.py ../samples/sysmon.xml --where ProcessGuid={b7e3f2a1-9f06-6938-0b00-000000000900}

  # decode a PowerShell -EncodedCommand blob (UTF-16LE base64)
  python3 parse-samples.py --decode JAB3ACAAPQAgAE4...

Run it with `python3 -I parse-samples.py ...` if you like; it imports only the stdlib.
"""
import argparse
import base64
import glob
import sys
import xml.etree.ElementTree as ET

NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"


def _find(parent, tag):
    """Find a child by tag, with or without the Windows events namespace."""
    el = parent.find(f"{NS}{tag}")
    if el is None:
        el = parent.find(tag)
    return el


def parse_file(path):
    """Yield dicts: {_id, _time, _channel, _computer, <EventData fields...>}."""
    tree = ET.parse(path)
    root = tree.getroot()
    events = root.findall(f"{NS}Event")
    if not events:
        events = root.findall("Event")
    for ev in events:
        sys_el = _find(ev, "System")
        data_el = _find(ev, "EventData")
        rec = {}
        if sys_el is not None:
            eid = _find(sys_el, "EventID")
            tc = _find(sys_el, "TimeCreated")
            ch = _find(sys_el, "Channel")
            cp = _find(sys_el, "Computer")
            rec["_id"] = eid.text.strip() if eid is not None and eid.text else "?"
            rec["_time"] = tc.get("SystemTime") if tc is not None else "?"
            rec["_channel"] = ch.text if ch is not None and ch.text else "?"
            rec["_computer"] = cp.text if cp is not None and cp.text else "?"
        if data_el is not None:
            for d in data_el:
                name = d.get("Name", "?")
                rec[name] = (d.text or "").strip()
        yield rec


def decode_enc(blob):
    """Decode a PowerShell -EncodedCommand value (base64 of UTF-16LE)."""
    pad = "=" * (-len(blob) % 4)
    return base64.b64decode(blob + pad).decode("utf-16-le", errors="replace")


def one_line(rec):
    eid = rec.get("_id", "?")
    t = rec.get("_time", "?")
    # pick the most informative field we have for a quick glance
    hint = (rec.get("CommandLine") or rec.get("TargetUserName") or rec.get("Image")
            or rec.get("QueryName") or rec.get("TargetObject") or rec.get("ScriptBlockText")
            or rec.get("TargetFilename") or "")
    hint = hint.replace("\n", " ")
    if len(hint) > 110:
        hint = hint[:107] + "..."
    return f"{t}  id={eid:<5} {hint}"


def main():
    ap = argparse.ArgumentParser(description="Read SOC-200 M02 synthetic event samples.")
    ap.add_argument("files", nargs="*", help="sample XML file(s), e.g. ../samples/security.xml")
    ap.add_argument("--id", action="append", help="only this Event ID (repeatable)")
    ap.add_argument("--where", action="append", default=[],
                    help="field=value filter, substring match (repeatable), e.g. ProcessGuid={...}")
    ap.add_argument("--full", action="store_true", help="print every field, not a one-liner")
    ap.add_argument("--decode", help="decode a -EncodedCommand base64 blob and exit")
    args = ap.parse_args()

    if args.decode:
        print(decode_enc(args.decode))
        return

    if not args.files:
        ap.error("give at least one sample file (or use --decode)")

    paths = []
    for f in args.files:
        paths.extend(sorted(glob.glob(f)) or [f])

    wanted = set(args.id) if args.id else None
    filters = []
    for w in args.where:
        if "=" not in w:
            ap.error(f"--where needs field=value, got {w!r}")
        k, v = w.split("=", 1)
        filters.append((k, v))

    rows = []
    for p in paths:
        try:
            rows.extend(parse_file(p))
        except (ET.ParseError, FileNotFoundError) as e:
            print(f"! {p}: {e}", file=sys.stderr)

    def keep(rec):
        if wanted and rec.get("_id") not in wanted:
            return False
        for k, v in filters:
            if v.lower() not in (rec.get(k, "") or "").lower():
                return False
        return True

    rows = [r for r in rows if keep(r)]
    rows.sort(key=lambda r: r.get("_time", ""))  # chronological

    for rec in rows:
        if args.full:
            print("=" * 78)
            print(f"EventID {rec.get('_id')}  @ {rec.get('_time')}  [{rec.get('_channel')}]")
            for k, v in rec.items():
                if k.startswith("_"):
                    continue
                print(f"  {k:24} {v}")
        else:
            print(one_line(rec))

    print(f"\n{len(rows)} event(s).", file=sys.stderr)


if __name__ == "__main__":
    main()
