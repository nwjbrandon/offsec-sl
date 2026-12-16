# LinkForge SSRF target - pinned, minimal. LOCAL LAB ONLY; do not deploy.
FROM python:3.12.8-slim-bookworm

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app.py .

EXPOSE 8080
CMD ["python3", "app.py"]
