#!/usr/bin/env python3
"""
load_to_es.py - SOC-200 Module 15 (SIEM Part One).

Parse, NORMALISE and bulk-index the synthetic telemetry in ../data/ into an
Elasticsearch index. Standard library only (urllib) - no pip installs, so the
ingest path is reproducible on any host with python3.

It demonstrates the two SIEM fundamentals this module teaches:

  1. PARSING  - three raw formats (sshd syslog text, Sysmon JSON, Zeek TSV) are
     each read with a format-specific parser.
  2. NORMALISATION - every event is mapped onto ONE small common schema modelled
     on Elastic Common Schema (ECS): @timestamp, event.*, host.name, source.ip,
     destination.ip, user.name, process.*, dns.* . After this, a single query
     can span Windows, Linux and network telemetry.

Enrichment added during normalisation (so detections stay generic, not
domain-specific): process.parent.name, dns.question.top_label_length, and an
ip->host.name map so Sysmon and Zeek events on the same box correlate.

Usage:
  python3 -I load_to_es.py                      # -> http://localhost:9200, index soc-logs
  python3 -I load_to_es.py --es-url http://localhost:9200 --index soc-logs
  python3 -I load_to_es.py --dry-run            # print normalised NDJSON, index nothing

NOTE: the pinned lab stack (docker/docker-compose.yml) runs Elasticsearch with
security DISABLED for simplicity, so no auth is needed. Do NOT do that on
anything exposed to a network. This is an offline, local-only lab.
"""
import argparse
import calendar
import json
import os
import re
import sys
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.normpath(os.path.join(HERE, "..", "data"))

# ip -> hostname, so network (Zeek) events correlate with endpoint (Sysmon) ones
IP2HOST = {"10.10.10.25": "WKSTN-01", "10.10.10.30": "WKSTN-02",
           "10.10.10.8": "SRV-APP01"}

AUTH_RE = re.compile(
    r"^(?P<mon>\w{3})\s+(?P<day>\d+)\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+sshd\[\d+\]:\s+(?P<result>Failed|Accepted)\s+"
    r"(?:password|publickey)\s+for\s+(?:invalid user\s+)?(?P<user>\S+)\s+"
    r"from\s+(?P<ip>\S+)\s+port\s+(?P<port>\d+)")
MONTHS = {m: i for i, m in enumerate(calendar.month_abbr) if m}


def iso(epoch):
    return time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime(epoch))


# ---- parsers + normalisers (one per source format) --------------------------
def norm_auth(year=2024):
    out = []
    path = os.path.join(DATA, "auth.log")
    for line in open(path):
        m = AUTH_RE.match(line.strip())
        if not m:
            continue
        g = m.groupdict()
        epoch = calendar.timegm((year, MONTHS[g["mon"]], int(g["day"]),
                                 *map(int, g["time"].split(":")), 0, 0))
        out.append({
            "@timestamp": iso(epoch),
            "event": {"module": "auth", "dataset": "auth.ssh",
                      "category": "authentication", "action": "ssh_login",
                      "outcome": "failure" if g["result"] == "Failed" else "success"},
            "host": {"name": g["host"]},
            "source": {"ip": g["ip"], "port": int(g["port"])},
            "user": {"name": g["user"]},
            "message": line.strip(),
        })
    return out


def norm_sysmon():
    out = []
    path = os.path.join(DATA, "sysmon.ndjson")
    for line in open(path):
        line = line.strip()
        if not line:
            continue
        e = json.loads(line)
        epoch = calendar.timegm(time.strptime(e["UtcTime"].split(".")[0],
                                              "%Y-%m-%d %H:%M:%S"))
        out.append({
            "@timestamp": iso(epoch),
            "event": {"module": "sysmon", "dataset": "sysmon.process_creation",
                      "category": "process", "action": "process-creation",
                      "code": str(e["EventID"])},
            "host": {"name": e["Computer"]},
            "user": {"name": e["User"]},
            "process": {
                "pid": e["ProcessId"],
                "name": e["Image"].rsplit("\\", 1)[-1],
                "executable": e["Image"],
                "command_line": e["CommandLine"],
                "parent": {"pid": e["ParentProcessId"],
                           "name": e["ParentImage"].rsplit("\\", 1)[-1],
                           "executable": e["ParentImage"]},
            },
            "message": e["CommandLine"],
        })
    return out


def _zeek_read(name):
    rows, fields = [], []
    for line in open(os.path.join(DATA, f"zeek_{name}.log")):
        line = line.rstrip("\n")
        if line.startswith("#fields"):
            fields = line.split("\t")[1:]
        elif not line.startswith("#"):
            rows.append(dict(zip(fields, line.split("\t"))))
    return rows


def norm_zeek_conn():
    out = []
    for r in _zeek_read("conn"):
        epoch = float(r["ts"])
        src = r["id.orig_h"]
        out.append({
            "@timestamp": iso(epoch),
            "event": {"module": "zeek", "dataset": "zeek.conn",
                      "category": "network", "action": "network_flow"},
            "host": {"name": IP2HOST.get(src, src)},
            "source": {"ip": src, "port": int(r["id.orig_p"]),
                       "bytes": int(r["orig_bytes"])},
            "destination": {"ip": r["id.resp_h"], "port": int(r["id.resp_p"]),
                            "bytes": int(r["resp_bytes"])},
            "network": {"transport": r["proto"], "protocol": r["service"]},
            "zeek": {"uid": r["uid"], "duration": float(r["duration"]),
                     "conn_state": r["conn_state"]},
            "message": f'{src} -> {r["id.resp_h"]}:{r["id.resp_p"]} {r["service"]}',
        })
    return out


def norm_zeek_dns():
    out = []
    for r in _zeek_read("dns"):
        epoch = float(r["ts"])
        src = r["id.orig_h"]
        q = r["query"]
        labels = q.split(".")
        top_len = len(labels[0]) if labels else 0
        registered = ".".join(labels[-2:]) if len(labels) >= 2 else q
        out.append({
            "@timestamp": iso(epoch),
            "event": {"module": "zeek", "dataset": "zeek.dns",
                      "category": "network", "action": "dns_query"},
            "host": {"name": IP2HOST.get(src, src)},
            "source": {"ip": src},
            "destination": {"ip": r["id.resp_h"], "port": 53},
            "dns": {"question": {"name": q, "type": r["qtype_name"],
                                 "registered_domain": registered,
                                 "top_label_length": top_len},
                    "answers": r["answers"]},
            "message": f'{src} {r["qtype_name"]} {q}',
        })
    return out


# ---- index mapping ----------------------------------------------------------
MAPPING = {
    "mappings": {"properties": {
        "@timestamp": {"type": "date"},
        "event": {"properties": {
            "module": {"type": "keyword"}, "dataset": {"type": "keyword"},
            "category": {"type": "keyword"}, "action": {"type": "keyword"},
            "outcome": {"type": "keyword"}, "code": {"type": "keyword"}}},
        "host": {"properties": {"name": {"type": "keyword"}}},
        "user": {"properties": {"name": {"type": "keyword"}}},
        "source": {"properties": {"ip": {"type": "ip"}, "port": {"type": "long"},
                                  "bytes": {"type": "long"}}},
        "destination": {"properties": {"ip": {"type": "ip"}, "port": {"type": "long"},
                                       "bytes": {"type": "long"}}},
        "network": {"properties": {"transport": {"type": "keyword"},
                                   "protocol": {"type": "keyword"}}},
        "process": {"properties": {
            "pid": {"type": "long"}, "name": {"type": "keyword"},
            "executable": {"type": "keyword"},
            "command_line": {"type": "wildcard"},
            "parent": {"properties": {"pid": {"type": "long"},
                                      "name": {"type": "keyword"},
                                      "executable": {"type": "keyword"}}}}},
        "dns": {"properties": {"question": {"properties": {
            "name": {"type": "keyword"}, "type": {"type": "keyword"},
            "registered_domain": {"type": "keyword"},
            "top_label_length": {"type": "long"}}},
            "answers": {"type": "keyword"}}},
        "message": {"type": "text"},
    }}
}


def req(method, url, body=None):
    data = body.encode() if isinstance(body, str) else body
    r = urllib.request.Request(url, data=data, method=method,
                               headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(r, timeout=30) as resp:
        return resp.status, resp.read().decode()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--es-url", default="http://localhost:9200")
    ap.add_argument("--index", default="soc-logs")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    docs = norm_auth() + norm_sysmon() + norm_zeek_conn() + norm_zeek_dns()
    docs.sort(key=lambda d: d["@timestamp"])
    print(f"normalised {len(docs)} events from 4 raw logs (3 formats)")

    if args.dry_run:
        for d in docs:
            print(json.dumps(d))
        return

    base = args.es_url.rstrip("/")
    idx = args.index
    # recreate the index with an explicit mapping (idempotent lab reload)
    try:
        req("DELETE", f"{base}/{idx}")
    except urllib.error.HTTPError:
        pass
    req("PUT", f"{base}/{idx}", json.dumps(MAPPING))

    bulk = []
    for d in docs:
        bulk.append(json.dumps({"index": {"_index": idx}}))
        bulk.append(json.dumps(d))
    body = ("\n".join(bulk) + "\n").encode()
    status, resp = req("POST", f"{base}/_bulk?refresh=true", body)
    errors = json.loads(resp).get("errors")
    print(f"bulk index -> HTTP {status}, errors={errors}")
    _, count = req("GET", f"{base}/{idx}/_count")
    print(f"index '{idx}' now holds {json.loads(count)['count']} documents")
    print("open Kibana at http://localhost:5601 -> Discover (data view: soc-logs*)")


if __name__ == "__main__":
    try:
        main()
    except urllib.error.URLError as e:
        sys.exit(f"ERROR: cannot reach Elasticsearch ({e}). Is the stack up? "
                 "Try: docker compose -f ../docker/docker-compose.yml up -d")
