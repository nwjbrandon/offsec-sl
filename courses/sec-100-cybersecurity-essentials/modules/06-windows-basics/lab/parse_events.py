#!/usr/bin/env python3
"""
parse_events.py  --  a tiny, stdlib-only reader for the lab's Windows event log.

It parses samples/security_events.xml (the same <Event> schema Event Viewer and
`wevtutil` produce) so you can filter and inspect events on ANY OS. This is the
analyst's equivalent of PowerShell's Get-WinEvent, built from first principles.

Examples:
    python3 parse_events.py list
    python3 parse_events.py list --id 4625
    python3 parse_events.py list --account jdoe
    python3 parse_events.py show 4111
    python3 parse_events.py count --id 4625 --account jdoe
    python3 parse_events.py decode <base64-string>

This is a HELPER, not a solution. It extracts and prints; the analysis is yours.
"""

import argparse
import base64
import os
import sys
import xml.etree.ElementTree as ET

HERE = os.path.dirname(os.path.abspath(__file__))
XML = os.path.join(HERE, "samples", "security_events.xml")
NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"


def load_events(path=XML):
    if not os.path.exists(path):
        sys.exit("Artifact not found: %s\nRun: python3 generate_artifacts.py" % path)
    root = ET.parse(path).getroot()
    events = []
    for ev in root.findall("%sEvent" % NS):
        sysel = ev.find("%sSystem" % NS)
        data = {}
        ed = ev.find("%sEventData" % NS)
        if ed is not None:
            for d in ed.findall("%sData" % NS):
                data[d.get("Name")] = (d.text or "")
        tc = sysel.find("%sTimeCreated" % NS)
        prov = sysel.find("%sProvider" % NS)
        ri = ev.find("%sRenderingInfo" % NS)
        msg = ""
        if ri is not None and ri.find("%sMessage" % NS) is not None:
            msg = ri.find("%sMessage" % NS).text or ""
        events.append({
            "RecordId": int(sysel.find("%sEventRecordID" % NS).text),
            "Time": tc.get("SystemTime") if tc is not None else "",
            "EventId": int(sysel.find("%sEventID" % NS).text),
            "Provider": prov.get("Name") if prov is not None else "",
            "Computer": (sysel.find("%sComputer" % NS).text
                         if sysel.find("%sComputer" % NS) is not None else ""),
            "Data": data,
            "Message": msg,
        })
    return events


def account_of(e):
    d = e["Data"]
    return d.get("TargetUserName") or d.get("SubjectUserName") or ""


def match(e, eid, account):
    if eid is not None and e["EventId"] != eid:
        return False
    if account is not None and account.lower() not in account_of(e).lower():
        return False
    return True


def cmd_list(args):
    for e in load_events():
        if match(e, args.id, args.account):
            print("[%d] %s  EID=%d  provider=%s  account=%s"
                  % (e["RecordId"], e["Time"], e["EventId"], e["Provider"],
                     account_of(e) or "-"))


def cmd_show(args):
    for e in load_events():
        if e["RecordId"] == args.record:
            print("RecordId : %d" % e["RecordId"])
            print("Time     : %s" % e["Time"])
            print("EventId  : %d" % e["EventId"])
            print("Provider : %s" % e["Provider"])
            print("Computer : %s" % e["Computer"])
            print("Message  : %s" % e["Message"])
            print("EventData:")
            for k, v in e["Data"].items():
                print("    %-24s %s" % (k, v))
            return
    sys.exit("No event with RecordId %d" % args.record)


def cmd_count(args):
    n = sum(1 for e in load_events() if match(e, args.id, args.account))
    print(n)


def cmd_decode(args):
    raw = base64.b64decode(args.text)
    # PowerShell -EncodedCommand uses UTF-16LE; try that first, then UTF-8.
    try:
        print(raw.decode("utf-16-le"))
    except UnicodeDecodeError:
        print(raw.decode("utf-8", "replace"))


def main(argv):
    ap = argparse.ArgumentParser(description="Read the lab Windows event log.")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("list", help="list events (optionally filtered)")
    p.add_argument("--id", type=int, help="filter by Event ID")
    p.add_argument("--account", help="filter by account substring")
    p.set_defaults(func=cmd_list)

    p = sub.add_parser("show", help="show one event in full by RecordId")
    p.add_argument("record", type=int)
    p.set_defaults(func=cmd_show)

    p = sub.add_parser("count", help="count matching events")
    p.add_argument("--id", type=int)
    p.add_argument("--account")
    p.set_defaults(func=cmd_count)

    p = sub.add_parser("decode", help="base64-decode a string (e.g. -EncodedCommand)")
    p.add_argument("text")
    p.set_defaults(func=cmd_decode)

    args = ap.parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main(sys.argv[1:])
