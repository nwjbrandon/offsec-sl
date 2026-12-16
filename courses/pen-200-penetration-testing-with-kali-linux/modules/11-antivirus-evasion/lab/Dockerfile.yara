# Tiny tooling image: YARA + python3 for building/encoding inert samples.
# Pinned base; `apt-get` needs outbound network ONCE at build time, after which
# the lab runs offline.
FROM debian:bookworm-20241202-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      yara \
      python3 \
      xxd \
      ca-certificates \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /rules
CMD ["sleep", "infinity"]
