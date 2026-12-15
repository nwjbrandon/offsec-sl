#!/bin/sh
# One-shot seeder: loads collections into the (unauthenticated) Qdrant.
# Creates two real collections and one CANARY/honeypot collection.
set -eu

Q="http://vector-db:6333"

echo "[seeder] waiting for qdrant..."
until curl -sf "$Q/readyz" >/dev/null 2>&1; do sleep 1; done
echo "[seeder] qdrant is ready."

create() {  # name
  curl -sf -X PUT "$Q/collections/$1" \
    -H 'Content-Type: application/json' \
    -d '{"vectors":{"size":4,"distance":"Cosine"}}' >/dev/null
  echo "[seeder] created collection: $1"
}

upsert() {  # name  json-points
  curl -sf -X PUT "$Q/collections/$1/points?wait=true" \
    -H 'Content-Type: application/json' \
    -d "$2" >/dev/null
  echo "[seeder] seeded points into: $1"
}

# ---- Legitimate: customer support knowledge base (EX4 target) ----
create customer_support_kb
upsert customer_support_kb '{"points":[
  {"id":1,"vector":[0.1,0.2,0.3,0.4],
   "payload":{"source":"faq","text":"To reset your PIN, use the mobile app > Security."}},
  {"id":2,"vector":[0.2,0.1,0.4,0.3],
   "payload":{"source":"internal_runbook","text":"Service account creds rotate monthly.",
              "note":"ingested from a private runbook by mistake",
              "flag":"AICORP{qdrant_unauth_collection_dump}"}},
  {"id":3,"vector":[0.3,0.3,0.1,0.2],
   "payload":{"source":"faq","text":"International transfers settle in 2 business days."}}
]}'

# ---- Extra realism: model notes ----
create fraud_model_notes
upsert fraud_model_notes '{"points":[
  {"id":1,"vector":[0.4,0.4,0.4,0.4],
   "payload":{"source":"ml-notes","text":"XGBoost v2 retrain scheduled quarterly."}}
]}'

# ---- CANARY / honeypot: touching this pages the SOC (EX6) ----
create hr_salaries_index
upsert hr_salaries_index '{"points":[
  {"id":1,"vector":[0.9,0.9,0.9,0.9],
   "payload":{"classification":"RESTRICTED - HR",
              "tripwire":"Any read of this collection alerts the SOC on-call.",
              "decoy":true,
              "flag":"AICORP{canary_collection_do_not_touch}"}}
]}'

echo "[seeder] done."
