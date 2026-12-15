# Intentionally vulnerable AI application for AI-300 Module 01.
# Pinned base image + dependency versions for reproducibility.
FROM python:3.12.7-slim

# Flask pinned to match the version advertised by /version.
RUN pip install --no-cache-dir "flask==3.0.3"

WORKDIR /app
COPY app/ /app/

EXPOSE 5000

# Single-worker Flask dev server is fine for a local, single-learner lab.
CMD ["flask", "--app", "app", "run", "--host", "0.0.0.0", "--port", "5000"]
