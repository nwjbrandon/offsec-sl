# AI-300 Module 10 lab: architecture recon portal + threat-model grader.
# Local only; nothing talks to the internet or a real model provider.
FROM python:3.12-slim

WORKDIR /app

COPY app/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app/ /app/

EXPOSE 5000

# gunicorn would be nicer for prod, but Flask's server keeps the lab dependency-light
CMD ["python", "portal.py"]
