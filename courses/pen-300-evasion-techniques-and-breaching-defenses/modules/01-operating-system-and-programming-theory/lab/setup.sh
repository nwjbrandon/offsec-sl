#!/usr/bin/env bash
# PEN-300 Module 01 - lab setup. Builds the toolbox container and pre-builds the
# two CAPSTONE "mystery" binaries (with a hidden flag section injected at build
# time). The per-exercise sample programs are compiled BY YOU during the
# exercises, not here. Safe to re-run.
set -euo pipefail
cd "$(dirname "$0")"

echo "[*] Checking Docker..."
if ! command -v docker >/dev/null 2>&1; then
  echo "[!] Docker is not installed. Install Docker Desktop or Docker Engine first." >&2
  exit 1
fi

echo "[*] Building the toolbox image and starting the container (needs network once)..."
docker compose up -d --build

echo "[*] Pre-building the capstone mystery binaries inside the container..."
# The flags are injected into a custom section at BUILD time so they are not in
# the source: the capstone requires you to enumerate sections to find them.
docker exec pen300-m01-labtools bash -euc '
  cd /work
  mkdir -p build

  # --- Mystery ELF: inject a ".osep_elf" section (base64 of the flag) ---
  gcc -O0 -no-pie -g -o build/mystery_elf src/mystery_elf.c
  printf "%s" "OSEP-SL{elf_pt_load_r-x_plus_rw_segments}" | base64 -w0 > /tmp/eflag.b64
  objcopy --add-section .osep_elf=/tmp/eflag.b64 \
          --set-section-flags .osep_elf=noload,readonly \
          build/mystery_elf build/mystery_elf.tmp
  mv -f build/mystery_elf.tmp build/mystery_elf
  rm -f /tmp/eflag.b64

  # --- Mystery PE (DLL): inject a ".osep" section (base64 of the flag) ---
  x86_64-w64-mingw32-gcc -O1 -shared -o build/mystery_pe.dll src/mystery_pe.c
  printf "%s" "OSEP-SL{pe_iat_resolves_imports_at_load_time}" | base64 -w0 > /tmp/pflag.b64
  x86_64-w64-mingw32-objcopy --add-section .osep=/tmp/pflag.b64 \
          build/mystery_pe.dll build/mystery_pe.dll.tmp
  mv -f build/mystery_pe.dll.tmp build/mystery_pe.dll
  rm -f /tmp/pflag.b64

  echo "[*] Capstone targets ready in /work/build:"
  ls -l build/mystery_elf build/mystery_pe.dll
'

cat <<'EOF'

[+] Lab is up. The container is named  pen300-m01-labtools  (no ports exposed).

    Open a shell in the toolbox:
      docker exec -it pen300-m01-labtools bash
      cd /work                      # src/ scripts/ build/ are here

    Quick confidence check (inside the container):
      gcc --version                 # native ELF toolchain
      x86_64-w64-mingw32-gcc --version   # MinGW: build a real PE on Linux
      python3 -c 'import pefile; print("pefile", pefile.__version__)'
      readelf --version | head -1

    Capstone targets (already built, flags hidden in a custom section):
      build/mystery_elf     build/mystery_pe.dll

    Record your findings in  osep.md  (on your host, in this lab folder).
    Begin at README Exercise 1. Tear down with  ./teardown.sh  when done.

EOF
