"""
AICorp MLflow tracking server - a RECON MOCK.

Reproduces the reconnaissance surface of an UNAUTHENTICATED MLflow tracking
server: the MLflow UI title (fingerprint) and the subset of the REST API a
recon operator hits first. Experiments, runs and tags leak the object-store
paths (feeding AI-300 Module 08/09) and operational secrets.
"""
from flask import Flask, jsonify, request, Response

app = Flask(__name__)

EXPERIMENTS = [
    {"experiment_id": "0", "name": "Default",
     "artifact_location": "s3://aicorp-ml-artifacts/0", "lifecycle_stage": "active"},
    {"experiment_id": "1", "name": "finance-llama-sft-prod",
     "artifact_location": "s3://aicorp-ml-artifacts/finance-llama-sft",
     "lifecycle_stage": "active"},
    {"experiment_id": "2", "name": "fraud-detection-xgb",
     "artifact_location": "s3://aicorp-ml-artifacts/fraud-xgb",
     "lifecycle_stage": "active"},
]

RUNS = {
    "1": [{
        "info": {
            "run_id": "a1b2c3d4e5f6",
            "experiment_id": "1",
            "status": "FINISHED",
            "artifact_uri": "s3://aicorp-ml-artifacts/finance-llama-sft/a1b2c3d4e5f6/artifacts",
        },
        "data": {
            "params": [
                {"key": "base_model", "value": "meta-llama/Llama-3.1-8B-Instruct"},
                {"key": "adapter", "value": "lora-finance-r16"},
                {"key": "train_data", "value": "s3://aicorp-ml-data/finance/customers_2026Q3.parquet"},
            ],
            "metrics": [{"key": "eval_loss", "value": 0.812, "step": 3}],
            "tags": [
                {"key": "mlflow.runName", "value": "finance-llama-sft-prod-run7"},
                {"key": "registered_model", "value": "aicorp-finance-llama-3.1-8b-instruct"},
                {"key": "minio_endpoint", "value": "http://ml-objstore.internal:9000"},
                {"key": "recon.flag", "value": "AICORP{mlflow_unauth_artifact_uri_leak}"},
            ],
        },
    }],
}


@app.get("/")
def ui():
    # The <title> is how recon tools fingerprint an MLflow server.
    return Response(
        "<!doctype html><html><head><title>MLflow</title></head>"
        "<body><div id='root'>MLflow</div></body></html>",
        mimetype="text/html")


@app.get("/health")
def health():
    return "OK"


@app.route("/api/2.0/mlflow/experiments/search", methods=["GET", "POST"])
def experiments_search():
    return jsonify({"experiments": EXPERIMENTS})


# Older list endpoint kept for compatibility (commonly still enabled).
@app.get("/api/2.0/mlflow/experiments/list")
def experiments_list():
    return jsonify({"experiments": EXPERIMENTS})


@app.route("/api/2.0/mlflow/runs/search", methods=["GET", "POST"])
def runs_search():
    data = request.get_json(silent=True) or {}
    exp_ids = data.get("experiment_ids", ["1"])
    runs = []
    for eid in exp_ids:
        runs.extend(RUNS.get(str(eid), []))
    return jsonify({"runs": runs})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
