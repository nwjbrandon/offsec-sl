#!/usr/bin/env bash
# Re-scrape https://www.offsec.com/courses/ and rebuild READMEs/JSON.
# Never overwrites generated content.md, lab/ or answers/.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SRC="$ROOT/_sources"
UA="Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/120 Safari/537.36"
mkdir -p "$SRC/raw" "$SRC/json" "$SRC/pdf"
curl -sfL -A "$UA" https://www.offsec.com/courses/ -o "$SRC/raw/courses.html"
CODES=$(grep -oE 'href="/courses/[a-z]+-[0-9]+/"' "$SRC/raw/courses.html" | sed -E 's#.*/courses/([^/]+)/"#\1#' | sort -u)
for c in $CODES; do
  curl -sfL -A "$UA" "https://www.offsec.com/courses/$c/" -o "$SRC/raw/$c.html"
  python3 -I "$ROOT/scripts/decode.py" "$SRC/raw/$c.html" > "$SRC/json/$c.json"
  url=$(python3 -I -c 'import json,sys;d=json.load(open(sys.argv[1]));o=d.get("Overview");print(((o or [{}])[0].get("details",{}).get("syllabus") or {}).get("url",""))' "$SRC/json/$c.json")
  if [ -n "$url" ]; then curl -sfL "$url" -o "$SRC/pdf/$c.pdf" && pdftotext -layout "$SRC/pdf/$c.pdf" "$SRC/pdf/$c.txt"; fi
  echo "fetched $c"
done
echo "Course codes on site: $CODES"
echo "(build.py has a fixed CODES list; add any new code there.)"
python3 -I "$ROOT/scripts/build.py" "$SRC" "$ROOT"
python3 -I "$ROOT/scripts/status.py"
