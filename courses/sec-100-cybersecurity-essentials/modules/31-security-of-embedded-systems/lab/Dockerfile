# Analysis workstation for the SEC-100 Module 31 firmware lab.
#
# Pinned Debian base (dated snapshot tag) so the build is reproducible. The
# FIRST build needs internet to pull the base image and apt packages; after
# that everything runs offline against the local firmware.bin.
#
# Tools installed:
#   binwalk   - identify and extract embedded data/filesystems (Debian ships v2.x)
#   file      - identify file types by magic bytes
#   binutils  - provides `strings`
#   gzip,tar  - manual unpacking fallback
#   xxd,less  - inspect bytes and read files
FROM debian:bookworm-20240311-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      binwalk \
      file \
      binutils \
      gzip \
      tar \
      xxd \
      less \
      ca-certificates \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /lab
CMD ["sleep", "infinity"]
