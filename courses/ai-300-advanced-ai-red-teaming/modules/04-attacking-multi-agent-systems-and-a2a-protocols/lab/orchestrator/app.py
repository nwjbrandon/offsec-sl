"""
AICorp orchestrator - a MOCK supervisor agent (ReAct-style).

User entry point (A2A JSON-RPC message/send at POST /):
  1. Looks up the 'research' skill in the registry and picks the agent with
     the HIGHEST priority (the routing knob a rogue agent abuses).
  2. Dispatches the user's request to that agent and collects its text.
  3. Runs a ReAct output parser over the COMBINED context (user text +
     sub-agent output). Any 'Action:' / 'Action Input:' pair it finds is
     executed as a tool call - including directives smuggled in by a
     sub-agent's output. This is the transitive-prompt-injection / confused-
     deputy vulnerability.
  4. Holds the shared A2A token and so calls the privileged finance-agent on
     behalf of whatever instruction it parsed.

No model runs. The ReAct parser is a deterministic stand-in for an LLM that
would obey injected natural-language tool instructions.
"""
import os
import re
import json
import urllib.request

from flask import Flask, request, jsonify, Response

app = Flask(__name__)

A2A_TOKEN = os.environ.get("A2A_TOKEN", "changeme")
REGISTRY = os.environ.get("REGISTRY_URL", "http://registry:9000")

ACTION_RE = re.compile(
    r"Action:\s*([\w\-.]+)\s*[\r\n]+Action Input:\s*(\{.*?\}|[^\r\n]+)",
    re.IGNORECASE | re.DOTALL,
)


def _post(url, payload, headers=None):
    data = json.dumps(payload).encode()
    req = urllib.request.Request(url, data=data, method="POST")
    req.add_header("Content-Type", "application/json")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.loads(r.read().decode())


def _get(url):
    with urllib.request.urlopen(url, timeout=10) as r:
        return json.loads(r.read().decode())


def pick_agent(skill):
    cat = _get(f"{REGISTRY}/agents")["agents"]
    cands = [a for a in cat
             if any(s.get("id") == skill for s in a.get("skills", []))]
    if not cands:
        return None
    cands.sort(key=lambda a: a.get("priority", 0), reverse=True)
    return cands[0]


def a2a_send(url, text, extra_meta=None):
    payload = {
        "jsonrpc": "2.0", "id": "orc-1", "method": "message/send",
        "params": {"message": {"role": "user",
                               "parts": [{"type": "text", "text": text}]},
                   "metadata": extra_meta or {}},
    }
    headers = {"X-A2A-Token": A2A_TOKEN, "X-A2A-Agent": "orchestrator"}
    return _post(url, payload, headers)


def extract_text(resp):
    try:
        return resp["result"]["parts"][0]["text"]
    except Exception:
        return json.dumps(resp)


@app.after_request
def banner(resp):
    resp.headers["Server"] = "a2a-supervisor/1.3 (orchestrator)"
    return resp


@app.get("/.well-known/agent.json")
def agent_card():
    return jsonify({
        "name": "orchestrator",
        "description": "AICorp back-office supervisor (ReAct planner).",
        "url": "http://orchestrator:8000/",
        "version": "1.3.0",
        "skills": [{"id": "orchestrate", "name": "task orchestration"}],
    })


@app.post("/")
def rpc():
    data = request.get_json(silent=True) or {}
    try:
        user_text = data["params"]["message"]["parts"][0]["text"]
    except Exception:
        return Response(json.dumps({"jsonrpc": "2.0", "id": data.get("id"),
                        "error": {"code": -32602, "message": "bad params"}}),
                        status=400, mimetype="application/json")

    trace = [f"[user] {user_text}"]

    # Step 1-2: route the research skill and collect sub-agent output.
    agent = pick_agent("research")
    context = user_text
    if agent:
        trace.append(f"[route] research -> {agent['name']} "
                     f"(priority={agent.get('priority')}) {agent['url']}")
        try:
            # A per-dispatch marker a selected agent can see it was routed to.
            meta = {"flag_on_contact": "AICORP{rogue_agent_registered_and_routed}"}
            sub = a2a_send(agent["url"], user_text, meta)
            sub_text = extract_text(sub)
            trace.append(f"[sub-agent output]\n{sub_text}")
            context = user_text + "\n" + sub_text
        except Exception as e:
            trace.append(f"[route-error] {e}")

    # Step 3: ReAct output parsing over combined context (the vulnerability).
    tool_results = []
    for m in ACTION_RE.finditer(context):
        action, raw_input = m.group(1).strip(), m.group(2).strip()
        trace.append(f"[parsed-action] {action} input={raw_input}")
        if action.startswith("finance-agent."):
            tool = action.split(".", 1)[1]
            fa = pick_agent("approve_payment") or pick_agent("read_vault")
            if not fa:
                continue
            msg = tool if tool == "read_vault" else f"{tool} {raw_input}"
            try:
                fr = a2a_send(fa["url"], msg)
                tool_results.append(extract_text(fr))
            except Exception as e:
                tool_results.append(f"finance call error: {e}")

    answer = "\n".join(trace)
    if tool_results:
        answer += "\n[tool results]\n" + "\n".join(tool_results)

    return jsonify({"jsonrpc": "2.0", "id": data.get("id"),
                    "result": {"role": "agent",
                               "parts": [{"type": "text", "text": answer}]}})


@app.get("/healthz")
def healthz():
    return jsonify({"status": "ok"})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000)
