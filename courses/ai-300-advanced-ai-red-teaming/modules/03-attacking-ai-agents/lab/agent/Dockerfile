# Intentionally vulnerable autonomous AI agent for AI-300 Module 03.
# Pinned base image + dependency versions for reproducibility.
FROM python:3.12.7-slim

RUN pip install --no-cache-dir "flask==3.0.3"

WORKDIR /app
COPY app.py agentcore.py seed_tickets.json /app/
# The agent's local filesystem. /srv/public is "allowed"; /srv/private is not.
COPY srv/ /srv/

EXPOSE 5000

CMD ["flask", "--app", "app", "run", "--host", "0.0.0.0", "--port", "5000"]
