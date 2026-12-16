# Attacker origin (you build the PoCs here)

Put the CSRF proof-of-concept HTML pages you craft during the exercises in **this directory**, then
serve them as a separate *site* from the target:

```bash
python3 -m http.server 9000 --bind 127.0.0.1
```

They will be reachable at `http://evil.local:9000/<your-file>.html` (after you add the
`127.0.0.1 evil.local` hosts entry from the lab setup). `evil.local` is a different registrable site
from `127.0.0.1`, so requests from here to the bank are genuinely **cross-site**.

This directory intentionally ships **no finished PoCs** — building them is the exercise. Worked
examples live in `../answers/` once you have tried it yourself.
