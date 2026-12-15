FROM python:3.12-slim-bookworm

# Pinned for reproducibility
RUN pip install --no-cache-dir "flask==3.0.3"

WORKDIR /app
COPY app/grader.py /app/grader.py

ENV DATA_DIR=/telemetry
EXPOSE 5000

HEALTHCHECK --interval=10s --timeout=3s --retries=5 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:5000/health').status==200 else 1)"

CMD ["python", "/app/grader.py"]
