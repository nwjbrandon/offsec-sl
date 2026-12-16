#!/usr/bin/env python3
"""
load_elastic.py - SOC-200 Module 16: bulk-load the synthetic dataset into the
local Elasticsearch started by ../docker/docker-compose.yml.

Standard-library only (urllib) - no `pip install` needed. It reads the NDJSON
produced by gen_intrusion_logs.py and POSTs it to the _bulk API of a LOCAL
Elasticsearch you own (default http://localhost:9200), into index `soc200-mod16`.
It only writes to the index you name; it contacts nothing but the local node.

Usage:
  python3 -I load_elastic.py                       # localhost:9200, ../data/events.ndjson
  python3 -I load_elastic.py --url http://localhost:9200 --index soc200-mod16
  python3 -I load_elastic.py --recreate            # delete + recreate the index first

Then in Kibana (http://localhost:5601) create a Data View on `soc200-mod16*`
with `@timestamp` as the time field, set the time range to 2025-03-11 12:30-13:40
UTC, and hunt with the KQL/EQL queries in ../../answers/.
"""
import json
import os
import sys
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_DATA = os.path.normpath(os.path.join(HERE, "..", "data", "events.ndjson"))

MAPPING = {
    "mappings": {
        "dynamic": True,
        "properties": {
            "@timestamp": {"type": "date"},
            "event": {"properties": {
                "dataset": {"type": "keyword"}, "action": {"type": "keyword"},
                "code": {"type": "keyword"}, "outcome": {"type": "keyword"}}},
            "host": {"properties": {"name": {"type": "keyword"}, "ip": {"type": "ip"}}},
            "user": {"properties": {"name": {"type": "keyword"},
                                    "domain": {"type": "keyword"}}},
            "source": {"properties": {"ip": {"type": "ip"}, "bytes": {"type": "long"}}},
            "destination": {"properties": {"ip": {"type": "ip"},
                                           "port": {"type": "long"},
                                           "bytes": {"type": "long"}}},
        },
    }
}


def req(method, url, body=None, ctype="application/json"):
    data = body.encode() if isinstance(body, str) else body
    r = urllib.request.Request(url, data=data, method=method)
    if data is not None:
        r.add_header("Content-Type", ctype)
    try:
        with urllib.request.urlopen(r, timeout=30) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()
    except urllib.error.URLError as e:
        print(f"ERROR: cannot reach {url}: {e}\n"
              f"Is the stack up?  docker compose -f docker/docker-compose.yml up -d")
        raise SystemExit(2)


def main(argv):
    url = "http://localhost:9200"
    index = "soc200-mod16"
    data_path = DEFAULT_DATA
    recreate = False
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--url":
            url = argv[i + 1]; i += 2; continue
        if a == "--index":
            index = argv[i + 1]; i += 2; continue
        if a == "--recreate":
            recreate = True; i += 1; continue
        if not a.startswith("--"):
            data_path = a
        i += 1

    url = url.rstrip("/")
    if not os.path.exists(data_path):
        print(f"dataset not found: {data_path}\nrun gen_intrusion_logs.py first")
        return 1

    st, _ = req("GET", url)
    if st != 200:
        print(f"Elasticsearch not healthy at {url} (status {st}).")
        return 2
    print(f"connected to {url}")

    if recreate:
        req("DELETE", f"{url}/{index}")
    st, body = req("PUT", f"{url}/{index}", json.dumps(MAPPING))
    if st not in (200, 201) and "resource_already_exists" not in body:
        print(f"index create warning ({st}): {body}")
    else:
        print(f"index {index} ready")

    # build _bulk payload in batches
    lines = []
    n = 0
    with open(data_path) as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            lines.append(json.dumps({"index": {}}))
            lines.append(line)
            n += 1
            if len(lines) >= 2000:
                _flush(url, index, lines); lines = []
    if lines:
        _flush(url, index, lines)
    req("POST", f"{url}/{index}/_refresh")
    print(f"loaded {n} documents into {index}. "
          f"Kibana -> Data View on {index}*, time field @timestamp.")
    return 0


def _flush(url, index, lines):
    payload = "\n".join(lines) + "\n"
    st, body = req("POST", f"{url}/{index}/_bulk",
                   payload, ctype="application/x-ndjson")
    if st != 200:
        print(f"bulk warning ({st}): {body[:300]}")
    else:
        j = json.loads(body)
        if j.get("errors"):
            print("  some bulk items reported errors (check mappings)")


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
