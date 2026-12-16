# Pinned analysis environment for the Module 23 detection lab.
# Gives you Python 3 + grep/awk + jq in a reproducible container, so the lab
# behaves identically on macOS, Linux or Windows. Using it is OPTIONAL: if you
# already have python3 and (optionally) jq on your host, you can skip Docker and
# run the lab directly in this directory.
FROM python:3.12.8-slim-bookworm

# jq is the one non-stdlib convenience used in a couple of exercises.
RUN apt-get update \
 && apt-get install -y --no-install-recommends jq \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /lab
# The lab directory is bind-mounted at runtime (see docker-compose.yml), so your
# edits to findings.txt persist on your host. Nothing is baked into the image.
CMD ["bash"]
