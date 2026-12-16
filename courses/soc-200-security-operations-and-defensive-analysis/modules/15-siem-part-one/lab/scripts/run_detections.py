#!/usr/bin/env python3
"""
run_detections.py - SOC-200 Module 15 (SIEM Part One).

"Detection as code": run every rule in ../detections/ against the indexed data
and report PASS/FAIL against each rule's own success criterion. Standard library
only. This is the local, scriptable equivalent of the Kibana Security Detection
Engine running your rules on a schedule - here you fire them on demand and see
exactly what each matches.

Each ../detections/*.json is:
  {name, attack, endpoint, rationale, success, body}
where endpoint is "_search" (Query DSL) or "_eql/search" (EQL), body is the
exact request sent to Elasticsearch, and success is one of:
  {"type": "min_hits", "value": N}
  {"type": "min_sequences", "value": N}                 # EQL sequences
  {"type": "agg_bucket_min_doc_count", "agg_path": "x", "value": N}

Usage:
  python3 -I run_detections.py
  python3 -I run_detections.py --es-url http://localhost:9200 --index soc-logs
"""
import argparse
import glob
import json
import os
import sys
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
DET = os.path.normpath(os.path.join(HERE, "..", "detections"))


def post(url, body):
    r = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST",
                               headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(r, timeout=30) as resp:
        return json.loads(resp.read().decode())


def evaluate(rule, resp):
    s = rule["success"]
    if s["type"] == "min_hits":
        got = resp["hits"]["total"]["value"]
        return got >= s["value"], f"{got} hit(s)"
    if s["type"] == "min_sequences":
        got = len(resp.get("hits", {}).get("sequences", []))
        return got >= s["value"], f"{got} sequence(s)"
    if s["type"] == "agg_bucket_min_doc_count":
        buckets = resp["aggregations"][s["agg_path"]]["buckets"]
        top = buckets[0] if buckets else None
        got = top["doc_count"] if top else 0
        who = f" ({top['key']})" if top else ""
        return got >= s["value"], f"top bucket {got}{who}"
    return False, "unknown success type"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--es-url", default="http://localhost:9200")
    ap.add_argument("--index", default="soc-logs")
    args = ap.parse_args()
    base = args.es_url.rstrip("/")

    files = sorted(glob.glob(os.path.join(DET, "*.json")))
    if not files:
        sys.exit("no detection files found in ../detections/")

    passed = 0
    print(f"{'RULE':52}  {'ATT&CK':16}  RESULT")
    print("-" * 92)
    for f in files:
        rule = json.load(open(f))
        url = f"{base}/{args.index}/{rule['endpoint']}"
        try:
            resp = post(url, rule["body"])
            ok, detail = evaluate(rule, resp)
        except urllib.error.HTTPError as e:
            ok, detail = False, f"HTTP {e.code}: {e.read().decode()[:80]}"
        except urllib.error.URLError as e:
            sys.exit(f"ERROR: cannot reach Elasticsearch ({e}). Is the stack up?")
        passed += ok
        flag = "PASS" if ok else "FAIL"
        print(f"{rule['name'][:52]:52}  {rule['attack']:16}  [{flag}] {detail}")
    print("-" * 92)
    print(f"{passed}/{len(files)} detections fired on the planted activity")
    sys.exit(0 if passed == len(files) else 1)


if __name__ == "__main__":
    main()
