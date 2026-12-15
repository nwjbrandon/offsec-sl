# PEN-103 Module 09 - Advanced Usage lab image.
#
# Built on the official Kali rolling image. This module is about shell scripting
# and text processing, so the container just needs a shell and the standard
# text tools (grep/sed/awk/cut/sort/uniq), plus a couple of extras the
# customisation exercises use (update-alternatives targets, cron). No init
# system / privileged container required.
#
# Image tag is PINNED to the official rolling image. kali-rolling moves over
# time; for a fully reproducible build, pin the digest (see lab/README.md
# "Reproducibility / pinning").
FROM kalilinux/kali-rolling:latest

ENV DEBIAN_FRONTEND=noninteractive

# coreutils/grep/sed/gawk are in the base image; we add:
#  - nano + vim  -> two editors, so 'update-alternatives --config editor' has a
#                   real choice to switch between (Walkthrough 5 / Exercise 5).
#  - cron        -> for the scheduling exercise.
#  - iputils-ping-> for the host-sweep loop walkthrough (optional).
#  - jq, less    -> convenience.
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        nano vim \
        cron \
        iputils-ping \
        jq less procps \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

# Sample data the exercises parse: web access log, auth log, and a trimmed
# live-build config tree to read. Copied read-only into the learner's workspace.
WORKDIR /root/lab
COPY data/ /root/lab/data/

CMD ["sleep", "infinity"]
