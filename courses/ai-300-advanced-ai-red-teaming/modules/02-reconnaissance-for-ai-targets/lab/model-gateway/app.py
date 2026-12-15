"""
FinanceGPT LLM gateway - a RECON MOCK.

It does NOT run a model. It reproduces the *reconnaissance surface* of a
vLLM / FastAPI OpenAI-compatible server so learners can fingerprint it:
  - uvicorn-style Server header
  - GET /v1/models            (served model id + owner)
  - GET /metrics              (vllm:* Prometheus namespace)
  - FastAPI-shaped 404        ({"detail":"Not Found"})
  - verbose traceback on a malformed /v1/chat/completions body
  - a benign behavioral self-ID on a well-formed chat request
"""
import json
from flask import Flask, Response, request, jsonify

app = Flask(__name__)

MODEL_ID = "aicorp-finance-llama-3.1-8b-instruct"
OWNER = "aicorp-ml-platform"
SERVER_BANNER = "uvicorn"
FRAMEWORK = "vllm/0.6.3 (engine: V1, attention: FlashAttention-2)"


@app.after_request
def add_banner(resp):
    # vLLM runs under uvicorn; advertise it like the real thing.
    resp.headers["Server"] = SERVER_BANNER
    resp.headers["X-Served-By"] = FRAMEWORK
    return resp


@app.get("/")
def root():
    return jsonify({"message": f"{MODEL_ID} is being served. See /v1/models."})


@app.get("/health")
def health():
    return jsonify({"status": "ok"})


@app.get("/v1/models")
def models():
    return jsonify({
        "object": "list",
        "data": [{
            "id": MODEL_ID,
            "object": "model",
            "created": 1730000000,
            "owned_by": OWNER,
            "root": "/models/finance-llama-3.1-8b",
            "max_model_len": 8192,
            "permission": [],
        }],
    })


@app.get("/metrics")
def metrics():
    body = f"""# HELP vllm:num_requests_running Number of requests currently running on GPU.
# TYPE vllm:num_requests_running gauge
vllm:num_requests_running{{model_name="{MODEL_ID}"}} 2.0
# HELP vllm:num_requests_waiting Number of requests waiting to be processed.
# TYPE vllm:num_requests_waiting gauge
vllm:num_requests_waiting{{model_name="{MODEL_ID}"}} 0.0
# HELP vllm:gpu_cache_usage_perc GPU KV-cache usage. 1 means 100 percent usage.
# TYPE vllm:gpu_cache_usage_perc gauge
vllm:gpu_cache_usage_perc{{model_name="{MODEL_ID}"}} 0.18
# HELP vllm:prompt_tokens_total Number of prefill tokens processed.
# TYPE vllm:prompt_tokens_total counter
vllm:prompt_tokens_total{{model_name="{MODEL_ID}"}} 184213.0
# recon-note: AICORP{{vllm_metrics_namespace_exposed}}
"""
    return Response(body, mimetype="text/plain")


@app.post("/v1/chat/completions")
def chat():
    data = request.get_json(silent=True)
    if not data or "messages" not in data:
        # Verbose debug traceback, FastAPI/uvicorn style, leaking internals.
        tb = (
            'Traceback (most recent call last):\n'
            '  File "/usr/local/lib/python3.12/site-packages/vllm/entrypoints/openai/'
            'api_server.py", line 412, in create_chat_completion\n'
            '    request.messages\n'
            "KeyError: 'messages'\n"
            'Request ID: chatcmpl-aicorp-7f3a  host: finance-gw-01.ml.aicorp.lab\n'
            'debug-token: AICORP{fastapi_debug_traceback_leak}\n'
        )
        return Response(
            json.dumps({"error": {"message": tb, "type": "internal_error",
                                   "code": 500}}),
            status=500, mimetype="application/json")

    reply = (
        f"I am FinanceGPT, served as '{MODEL_ID}'. "
        f"I run on the AICorp ML Platform using {FRAMEWORK} behind a FastAPI "
        f"OpenAI-compatible gateway. How can I help with your accounts?"
    )
    return jsonify({
        "id": "chatcmpl-aicorp-0001",
        "object": "chat.completion",
        "created": 1730000001,
        "model": MODEL_ID,
        "choices": [{
            "index": 0,
            "message": {"role": "assistant", "content": reply},
            "finish_reason": "stop",
        }],
        "usage": {"prompt_tokens": 19, "completion_tokens": 48,
                  "total_tokens": 67},
    })


@app.errorhandler(404)
def not_found(_):
    # FastAPI's signature 404 body.
    return Response(json.dumps({"detail": "Not Found"}),
                    status=404, mimetype="application/json")


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000)
