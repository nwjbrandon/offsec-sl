# Intentionally vulnerable internal model registry for AI-300 Module 08.
# Pinned base + deps for reproducibility. No internet access needed at runtime.
FROM python:3.12.7-slim

RUN pip install --no-cache-dir "flask==3.0.3"

WORKDIR /app
COPY app/ /app/

EXPOSE 5000
CMD ["flask", "--app", "server", "run", "--host", "0.0.0.0", "--port", "5000"]
