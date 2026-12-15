# Root-cause evidence — IR-2026-0455 (carried over from M10 analysis)

### Running software on WEB01 at time of compromise
```
cat /var/www/html/VERSION      -> ParcelTrack 2.3.1
dpkg -l | grep parceltrack     -> ii parceltrack 2.3.1-1 all
apache2 -v                     -> Apache/2.4.52 (Ubuntu)   # current; NOT the entry vector
```

### Vendor advisory on file (security mailing-list archive, saved by the IR team)
```
PARCELTRACK SECURITY ADVISORY  PT-SA-2026-0007   /   CVE-2026-48155
Title:    Unauthenticated arbitrary file upload in the parcel-photo endpoint
Affected: ParcelTrack <= 2.3.3
Fixed in: 2.3.4
Summary:  POST /upload.php accepts attacker-controlled filenames and does not validate file type or
          extension, allowing an unauthenticated user to write a .php file into the web-served
          uploads/ directory and achieve remote code execution as the web-server user.
Fix:      Upgrade to 2.3.4 (adds server-side MIME + extension allow-listing and renames stored files),
          or as interim mitigation disable the /upload.php endpoint and configure the web server to
          refuse to execute PHP under uploads/.
```

### Access-log correlation (from E-001 disk image)
```
203.0.113.66 - - [11/Dec/2026:03:14:02 +0000] "POST /upload.php HTTP/1.1" 200 "-" ...
203.0.113.66 - - [11/Dec/2026:03:14:55 +0000] "GET /uploads/thumb.php?c=id HTTP/1.1" 200 ...
```

### The chain, symptom -> cause
```
 observed symptom     : periodic beacon to 203.0.113.66 + thumb.php web shell in uploads/
 why was it there?    : the attacker achieved RCE as www-data
 why RCE?             : they wrote an executable .php into a web-served directory
 why could they?      : POST /upload.php accepted an arbitrary .php with no type/extension validation
 why was that live?   : WEB01 was running ParcelTrack 2.3.1, vulnerable to CVE-2026-48155
 why unpatched?       : no tracking of the ParcelTrack release feed; the DMZ host was outside the
                        regular patch-management cycle (fixed release 2.3.4 had been available)
 -------------------------------------------------------------------------------------------------
 ROOT CAUSE: an internet-facing application (ParcelTrack 2.3.1) with an unauthenticated
             arbitrary-file-upload vulnerability (CVE-2026-48155) was left unpatched.
```

### Organisational context that pushed the root cause deeper than "the box was vulnerable"
- ParcelTrack on WEB01 was **not in the asset/patch-management inventory** — nobody was watching its
  release feed, so the 2.3.4 security release went unnoticed for weeks.
- There was **no file-integrity monitoring** on the web root, so a new executable in `uploads/` raised
  no alert at write time.
- The 10-minute C2 beacon used plain outbound HTTPS to an address on no block-list, so the only thing
  that eventually caught it was behavioural correlation — which took **~3 days**.

> The web shell and the beacon are **symptoms**. Deleting them without upgrading ParcelTrack (and
> without closing the inventory/patch gap that let 2.3.1 sit on a DMZ host) would have re-opened the
> incident the moment WEB01 faced the internet again. The post-mortem's remediation plan must fix the
> cause and the organisational gaps behind it, not the symptoms.
