# PEN-300 Module 01 - OS & Programming Theory lab toolbox (local, legal).
#
# A small Debian image with the inspection toolchain used throughout the lab:
#   - gcc / binutils (readelf, objdump, nm, size, objcopy) for ELF work
#   - gcc-mingw-w64 (x86_64-w64-mingw32-*) to BUILD a real PE on Linux
#   - gdb, strace, ltrace to watch registers, stack frames and syscalls
#   - python3 + pefile for programmatic PE parsing
# Nothing in this image is offensive; it is a read/inspect toolbox for files
# YOU compile locally. No network is needed once the image is built.
FROM debian:12.8-slim

ENV DEBIAN_FRONTEND=noninteractive

# The base image tag is pinned for reproducibility; the apt packages below are
# whatever bookworm currently serves (exact apt version pins break as the suite
# updates, so we pin the snapshot at the image level instead).
RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential \
        gdb \
        binutils \
        gcc-mingw-w64-x86-64 \
        python3 \
        python3-pefile \
        strace \
        ltrace \
        file \
        xxd \
        bsdextrautils \
        procps \
        less \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /work

# Stay alive so the learner can `docker exec` in to build and inspect.
CMD ["sleep", "infinity"]
