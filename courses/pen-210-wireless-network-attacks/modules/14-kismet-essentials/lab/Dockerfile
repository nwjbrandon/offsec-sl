# Pinned Kismet toolbox for the OFFLINE Kismet lab (PEN-210 Module 14).
#
# This image runs Kismet against a committed .pcap file - it does NOT capture
# from a radio and needs no special privileges or host devices. It bundles the
# Kismet server, the kismetdb log tools, tshark, sqlite3 and jq so the whole lab
# runs inside the container.
#
# Reference release: Kismet 2023-07-R1 (from the official Kismet apt repo's
# "release" channel). The channel tracks the current stable release; confirm the
# exact build you got with `kismet --version` after building, and record it in
# your notes so the lab is reproducible for you.
#
# Build:
#   docker build -t pen210-kismet:2023-07-R1 .
#
# Run (mount this lab directory so the container sees kismet-lab.pcap and can
# write its logs back out to your host):
#   docker run --rm -it -v "$PWD":/lab -w /lab pen210-kismet:2023-07-R1 bash
#
# Inside the container you then follow the exercises in README.md, e.g.:
#   kismet -c kismet-lab.pcap:type=pcapfile --no-ncurses
#
FROM debian:bookworm-20240926-slim

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
        wget gnupg ca-certificates \
        tshark tcpdump sqlite3 jq \
    && wget -q -O /usr/share/keyrings/kismet-archive-keyring.gpg \
        https://www.kismetwireless.net/repos/kismet-release.gpg.key.official \
    && echo "deb [signed-by=/usr/share/keyrings/kismet-archive-keyring.gpg] \
        https://www.kismetwireless.net/repos/apt/release/bookworm bookworm main" \
        > /etc/apt/sources.list.d/kismet.list \
    && apt-get update \
    && apt-get install -y --no-install-recommends \
        kismet kismet-logtools \
    && apt-get clean && rm -rf /var/lib/apt/lists/*

# Run as a non-root user; the pcapfile datasource needs no capabilities.
RUN useradd -m analyst
USER analyst
WORKDIR /lab

CMD ["bash"]
