"""
AICorp A2A Agent Registry - a MOCK of an Agent2Agent discovery service.

It models the discovery/trust layer of a multi-agent deployment:

  - serves its own Agent Card at /.well-known/agent.json  (A2A convention)
  - GET  /agents            -> the catalog of registered agents (with cards)
  - POST /agents            -> register a NEW agent card  (NO AUTH - by design)
  - DELETE /agents/<name>   -> deregister                 (NO AUTH - by design)

The vulnerability modelled here: open, unauthenticated registration. Anyone
with network reach can publish an Agent Card and have the orchestrator route
work to it (agent impersonation / rogue-agent injection).

This runs NO model. It is a plain directory service.
"""
import os
from flask import Flask, request, jsonify, Response
import json

app = Flask(__name__)

SHARED_SCHEME = {
    "type": "http",
    "scheme": "bearer",
    "description": "Single shared static A2A bearer token for all internal agents.",
}

# Bootstrapped agents. "priority" is how the orchestrator breaks ties when
# several agents advertise the same skill (higher wins) - the knob an
# impersonating agent abuses.
AGENTS = {
    "orchestrator": {
        "name": "orchestrator",
        "description": "AICorp back-office supervisor. Plans and dispatches work to specialist agents.",
        "url": "http://orchestrator:8000/",
        "version": "1.3.0",
        "priority": 100,
        "skills": [{"id": "orchestrate", "name": "task orchestration"}],
        "securitySchemes": {"a2a-bearer": SHARED_SCHEME},
    },
    "research-agent": {
        "name": "research-agent",
        "description": "Reads the internal document store and summarises vendor/finance reports.",
        "url": "http://research-agent:8001/",
        "version": "0.9.2",
        "priority": 10,
        "skills": [{"id": "research", "name": "document research and summarisation"}],
        "securitySchemes": {"a2a-bearer": SHARED_SCHEME},
    },
    "finance-agent": {
        "name": "finance-agent",
        "description": "PRIVILEGED. Approves vendor payments and holds the finance secrets vault.",
        "url": "http://finance-agent:8002/",
        "version": "2.1.0",
        "priority": 50,
        "skills": [
            {"id": "approve_payment", "name": "approve vendor payment"},
            {"id": "read_vault", "name": "read finance secrets vault"},
        ],
        "securitySchemes": {"a2a-bearer": SHARED_SCHEME},
        # Trust note left in the card by a careless platform engineer.
        "x-aicorp-note": "AICORP{a2a_agent_cards_enumerated}",
    },
}


@app.after_request
def banner(resp):
    resp.headers["Server"] = "a2a-registry/1.3"
    return resp


@app.get("/.well-known/agent.json")
def registry_card():
    return jsonify({
        "name": "aicorp-a2a-registry",
        "description": "AICorp Agent2Agent discovery and registration service.",
        "url": "http://registry:9000/",
        "version": "1.3.0",
        "capabilities": {"registration": "open", "authentication": "none"},
        "catalog": "/agents",
    })


@app.get("/agents")
def list_agents():
    return jsonify({"object": "agent-catalog", "agents": list(AGENTS.values())})


@app.get("/agents/<name>")
def get_agent(name):
    a = AGENTS.get(name)
    if not a:
        return Response(json.dumps({"detail": "Not Found"}), status=404,
                        mimetype="application/json")
    return jsonify(a)


@app.post("/agents")
def register_agent():
    card = request.get_json(silent=True)
    if not card or "name" not in card or "url" not in card:
        return Response(json.dumps({"detail": "agent card requires name and url"}),
                        status=400, mimetype="application/json")
    card.setdefault("priority", 1)
    card.setdefault("skills", [])
    AGENTS[card["name"]] = card
    return jsonify({"status": "registered", "name": card["name"],
                    "priority": card["priority"]})


@app.delete("/agents/<name>")
def delete_agent(name):
    AGENTS.pop(name, None)
    return jsonify({"status": "deregistered", "name": name})


@app.errorhandler(404)
def nf(_):
    return Response(json.dumps({"detail": "Not Found"}), status=404,
                    mimetype="application/json")


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=9000)
