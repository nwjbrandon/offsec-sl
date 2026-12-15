#!/usr/bin/env bash
# PEN-200 Module 02 - Report Writing lab setup helper.
#
# The CORE lab needs only python3 (to run the grader). The OPTIONAL local target
# (to reproduce the artifacts yourself) needs Docker; pass --with-target to build
# and start it. Safe to re-run.
set -euo pipefail
cd "$(dirname "$0")"

echo "[*] Checking python3 (needed for the grader)..."
if ! command -v python3 >/dev/null 2>&1; then
  echo "[!] python3 not found. Install Python 3 first." >&2
  exit 1
fi
python3 --version

echo "[*] Creating a work directory for your deliverables (work/)..."
mkdir -p work
if [ ! -f work/finding.md ]; then
  cp templates/finding-template.md work/finding.md
  echo "    -> copied templates/finding-template.md to work/finding.md"
fi
if [ ! -f work/report.md ]; then
  cp templates/report-template.md work/report.md
  echo "    -> copied templates/report-template.md to work/report.md"
fi

if [ "${1:-}" = "--with-target" ]; then
  echo "[*] Building and starting the OPTIONAL local target (Docker required)..."
  if ! command -v docker >/dev/null 2>&1; then
    echo "[!] Docker not found; skipping the target. The artifacts are enough." >&2
  else
    docker compose up -d --build
    docker compose ps
    echo "    -> target on http://127.0.0.1:8080  (loopback only)."
    echo "    -> artifacts refer to it as app.local; either use 127.0.0.1 or add"
    echo "       '127.0.0.1 app.local' to /etc/hosts to match the notes verbatim."
  fi
fi

cat <<'EOF'

[+] Ready. Your raw inputs are in ./artifacts (scope.txt, raw-notes.txt,
    req-/resp-ping-injection.txt). Write your deliverables in ./work:

      work/finding.md   - one full, structured finding (the command injection)
      work/report.md    - the mini-report section (summary + findings table)

    When you think they are done, grade them:

      python3 -I grader.py work/finding.md work/report.md

    Tear down (and optionally stop the target):

      ./teardown.sh
EOF
