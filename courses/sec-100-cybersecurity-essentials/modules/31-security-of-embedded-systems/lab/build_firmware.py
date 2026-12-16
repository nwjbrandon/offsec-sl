#!/usr/bin/env python3
"""
build_firmware.py - builds the benign synthetic firmware image for the
SEC-100 Module 31 (Security of Embedded Systems) lab.

It is the "vendor build server": it bakes a small fake root filesystem for a
made-up device (the EdgeMini EM-100 router) into a single firmware image,
`firmware.bin`, the way a real vendor ships a `.bin` to its update server.

The image layout mimics a real consumer-router firmware blob:

    +--------------------------------------------------------------+
    | ASCII vendor header  (magic 'EMFW', product, version, date)  |  <- `strings`/`file`
    +--------------------------------------------------------------+
    | gzip-compressed tar of the root filesystem (rootfs)          |  <- binwalk finds this
    +--------------------------------------------------------------+
    | ASCII footer / CRC placeholder                               |
    +--------------------------------------------------------------+

The rootfs deliberately contains the sort of mistakes real firmware ships with:
hardcoded credentials, a hardcoded API key, a bundled private key, telnet left
enabled, and a planted marker string. NONE of it is real: the key is a labelled
placeholder, the hashes are of throwaway strings, and the device does not exist.

The build is DETERMINISTIC (fixed mtimes, sorted members, gzip mtime=0) so every
learner who runs it gets a byte-identical `firmware.bin`, which keeps the grader
reproducible.

    Usage:  python3 build_firmware.py            # writes ./firmware.bin
            python3 -I build_firmware.py         # isolated mode, also fine

Do NOT read the planted secrets out of this file and call it a day - the whole
point of the lab is to RECOVER them from firmware.bin with analysis tools.
"""

import gzip
import io
import os
import tarfile

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "firmware.bin")

FIXED_MTIME = 0  # epoch, for a reproducible build

# --- the planted rootfs ------------------------------------------------------
# Each entry: (path inside rootfs, file mode, bytes). Order is sorted on build.

PASSWD = b"""root:x:0:0:root:/root:/bin/sh
admin:x:1000:1000:Administrator:/home/admin:/bin/sh
nobody:x:65534:65534:nobody:/:/sbin/nologin
"""

# A throwaway DES/MD5-style crypt field. This is NOT a real credential; it hashes
# the string "admin" with a fixed salt so the lab is self-contained.
SHADOW = b"""root:$1$emlab$7Qb0wZl2nN9pP3rT6uV8y0:19000:0:99999:7:::
admin:$1$emlab$kJ3hF7sG2dL9mN4pQ8rS1/:19000:0:99999:7:::
nobody:*:19000:0:99999:7:::
"""

# The classic sin: the web admin password sitting in a world-readable config.
DEVICE_CONF = b"""# EdgeMini EM-100 device configuration
# WARNING (vendor TODO, never done): move secrets out of the image before GA
hostname=edgemini-em100
lan_ip=192.168.1.1

# Web administration
admin_user=admin
admin_password=Sup3rS3cret!2021

# Remote management
telnet_enabled=1
ssh_enabled=0
telnet_port=23

# Cloud / companion-app backend
cloud_api_host=api.edgemini-cloud.example
cloud_api_key=emk_live_7f3d9c2e1a4b6d8fFAKE0000
"""

# inittab leaves a telnet daemon respawning on every boot - no auth hardening.
INITTAB = b"""::sysinit:/etc/init.d/rcS
::respawn:/usr/sbin/telnetd -l /bin/sh
::respawn:/usr/sbin/httpd -h /www
::shutdown:/bin/umount -a -r
"""

BANNER = b"""
  EdgeMini EM-100 Router
  Firmware v1.2.7  (build 20210914)
  (c) Edgemini Networks - internal build, do not distribute
"""

# A bundled private key. This is a LABELLED PLACEHOLDER, not a usable key.
DEVICE_KEY = b"""-----BEGIN RSA PRIVATE KEY-----
THIS IS A FAKE PLACEHOLDER KEY FOR THE SEC-100 EMBEDDED LAB.
It is not a real private key and cannot decrypt or sign anything.
A real firmware image would ship the device's actual private key here,
which is why shipping keys inside firmware is a serious mistake.
AAAAB3NzaC1yc2EAAAADAQABAAABAQDLABONLYEXAMPLEEXAMPLEEXAMPLE0000
-----END RSA PRIVATE KEY-----
"""

# A CGI script with a second hardcoded secret, the way real cgi-bin dirs do.
STATUS_CGI = b"""#!/bin/sh
# status.sh - returns device status to the companion app
API_KEY="emk_live_7f3d9c2e1a4b6d8fFAKE0000"
echo "Content-type: application/json"
echo ""
echo "{\\"model\\":\\"EM-100\\",\\"fw\\":\\"1.2.7\\",\\"key\\":\\"$API_KEY\\"}"
"""

INDEX_HTML = b"""<!doctype html><html><head><title>EdgeMini EM-100</title></head>
<body><h1>EdgeMini EM-100</h1><p>Please log in to manage your device.</p></body></html>
"""

# Fake "binaries" - just enough bytes to look like ELF stubs to `file`/strings.
ELF_STUB = (b"\x7fELF\x01\x01\x01\x00" + b"\x00" * 8 +
            b"EdgeMini busybox v1.21.1 (2021-09-14)\x00"
            b"telnetd httpd init sh login\x00")

# The planted marker the learner must recover to prove extraction worked.
MARKER = b"EMBEDDED_LAB_MARKER{b1nw4lk_extr4ct10n_0k}\n"

VENDOR_README = b"""EdgeMini EM-100 firmware root filesystem.
If you can read this, you have successfully unpacked the firmware image.
See /.marker for the lab marker, /etc/config/device.conf for the device
configuration, and /etc/ssl/private/device.key for the bundled key.
"""

ROOTFS = [
    (".marker", 0o644, MARKER),
    ("README.vendor", 0o644, VENDOR_README),
    ("bin/busybox", 0o755, ELF_STUB),
    ("etc/banner", 0o644, BANNER),
    ("etc/config/device.conf", 0o644, DEVICE_CONF),
    ("etc/inittab", 0o644, INITTAB),
    ("etc/passwd", 0o644, PASSWD),
    ("etc/shadow", 0o640, SHADOW),
    ("etc/ssl/private/device.key", 0o600, DEVICE_KEY),
    ("usr/sbin/telnetd", 0o755, ELF_STUB),
    ("www/cgi-bin/status.sh", 0o755, STATUS_CGI),
    ("www/index.html", 0o644, INDEX_HTML),
]


def build_rootfs_tar():
    """Return the bytes of a deterministic tar of the rootfs."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.GNU_FORMAT) as tar:
        for path, mode, data in sorted(ROOTFS):
            info = tarfile.TarInfo(name="rootfs/" + path)
            info.size = len(data)
            info.mode = mode
            info.mtime = FIXED_MTIME
            info.uid = info.gid = 0
            info.uname = info.gname = "root"
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def gzip_bytes(data):
    """Deterministic gzip (mtime=0, no filename)."""
    buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=buf, mtime=0) as gz:
        gz.write(data)
    return buf.getvalue()


def build_image():
    header = (
        b"EMFW"                                   # 4-byte vendor magic
        b"\x01\x02\x07\x00"                       # version 1.2.7 as bytes
        b"product=EdgeMini EM-100 Router\n"
        b"version=1.2.7\n"
        b"build_date=2021-09-14\n"
        b"vendor=Edgemini Networks\n"
        b"fs=gzip+tar\n"
    )
    header = header + b"\x00" * (256 - len(header))  # pad header to 256 bytes

    payload = gzip_bytes(build_rootfs_tar())

    footer = b"\n__EMFW_END__ crc32=0x00000000 (placeholder)\n"

    return header + payload + footer


def main():
    image = build_image()
    with open(OUT, "wb") as fh:
        fh.write(image)
    print(f"[+] wrote {OUT} ({len(image)} bytes)")
    print("[+] analyse it - do not read the recipe. Start with:  file firmware.bin")


if __name__ == "__main__":
    main()
