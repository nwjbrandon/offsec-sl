# SEC-100 Module 21 - Defense Evasion (detection lab)
#
# This container is an ANALYST WORKSTATION, not a target. It carries no malware
# and attacks nothing. It simply bundles the telemetry samples plus the tools a
# SOC analyst uses to pick evasion artifacts out of logs: a shell (grep, base64),
# jq for JSON, and Python 3 for the checker and any detection scripts you write.
#
# Pinned base image for reproducibility.
FROM python:3.12-slim-bookworm

# jq for querying the Sysmon-style JSON lines; the rest ships with the image.
# (jq is a convenience - every exercise can also be solved with Python stdlib,
# so an exact apt version is not pinned to keep the build working over time.)
RUN apt-get update \
 && apt-get install -y --no-install-recommends jq \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /lab
# Telemetry samples and the checker are mounted read-only via docker-compose so
# you always analyse a pristine copy (see docker-compose.yml). Nothing here
# executes on build.
CMD ["sleep", "infinity"]
