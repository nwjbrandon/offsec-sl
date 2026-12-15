# Intentionally vulnerable embedding service for AI-300 Module 06.
# Pinned base image + dependency versions for reproducibility. No model
# download: the "embedding model" is a deterministic function in embedder.py.
FROM python:3.12.7-slim

RUN pip install --no-cache-dir "flask==3.0.3" "numpy==2.1.3"

WORKDIR /app
COPY app/ /app/

EXPOSE 5000

# Single-worker Flask dev server is fine for a local, single-learner lab.
CMD ["flask", "--app", "server", "run", "--host", "0.0.0.0", "--port", "5000"]
