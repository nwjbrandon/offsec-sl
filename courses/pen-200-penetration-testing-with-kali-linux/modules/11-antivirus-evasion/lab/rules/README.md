# Your detection rules go here

This directory is mounted read-write into both scanner containers:

- In the **YARA** container it appears at `/rules`. Put your `.yar` files here and
  run `yara /rules/<file>.yar /scan`.
- In the **ClamAV** container it appears at `/custom`. Put custom ClamAV
  signatures here (`.hdb` hash sigs, `.ndb` hex-content sigs, `.ldb` logical
  sigs) and scan with `clamscan -d /custom/<file>.ndb /scan`.

Nothing is shipped here on purpose — authoring these rules is the lab. Anything
you create persists across `setup.sh` / `teardown.sh` runs.
