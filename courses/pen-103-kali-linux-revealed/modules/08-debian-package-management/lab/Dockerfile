# PEN-103 Module 08 - Debian Package Management lab image.
#
# Built on the official Kali rolling image. This module is about apt/dpkg, so
# the container does NOT need a full init system (unlike Module 05): package
# management works fine with a plain shell as PID 1. We pre-install a small set
# of utilities the exercises inspect, and copy in a helper script that creates
# a deliberately BROKEN package state for the repair exercise.
#
# Image tag is PINNED to the official rolling image. kali-rolling moves over
# time; for a fully reproducible build, pin the digest (see lab/README.md
# "Reproducibility / pinning").
FROM kalilinux/kali-rolling:latest

ENV DEBIAN_FRONTEND=noninteractive

# A minimal toolset: apt/dpkg are already present; add the things the exercises
# search for, inspect, and own files from. We intentionally do NOT pre-install
# 'tree', 'cowsay' or 'figlet' - installing those is the point of the lab.
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        apt-utils \
        gnupg \
        less nano \
        procps iproute2 \
        kali-archive-keyring \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

# Helper that creates a reproducible broken state (an unpacked-but-unconfigured
# package) for Exercise 6. The learner runs it, then repairs with dpkg/apt.
COPY break-package.sh /opt/break-package.sh
RUN chmod +x /opt/break-package.sh

WORKDIR /root

# A plain shell as PID 1 is all package management needs. 'docker exec' gives
# the learner an interactive root shell.
CMD ["sleep", "infinity"]
