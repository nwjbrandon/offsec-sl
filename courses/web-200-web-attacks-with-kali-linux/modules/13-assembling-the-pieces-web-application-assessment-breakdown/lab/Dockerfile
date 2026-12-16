# WEB-200 Module 13 capstone target: "Meridian Outfitters" (fictional company).
# Deliberately vulnerable. Build and run via docker-compose.yml. localhost only.
FROM python:3.12.8-slim-bookworm

# iputils-ping gives the diagnostics endpoint a real `ping` binary to shell out
# to -- which is the whole point of the command-injection exercise.
RUN apt-get update \
 && apt-get install -y --no-install-recommends iputils-ping \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/app

COPY app/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app/ /opt/app/

# The final-objective flag the RCE exercise reads off the filesystem.
# Baked at build time so the running container always carries it.
RUN mkdir -p /opt/flag \
 && printf 'WEB200-CAP-RCE-a41d7e52\n' > /opt/flag/proof.txt \
 && chmod 0644 /opt/flag/proof.txt

EXPOSE 8080
CMD ["python", "-u", "app.py"]
