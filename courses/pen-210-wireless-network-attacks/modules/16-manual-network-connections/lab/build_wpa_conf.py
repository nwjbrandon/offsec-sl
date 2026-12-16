#!/usr/bin/env python3
"""
build_wpa_conf.py - offline wpa_supplicant workflow helper for PEN-210 Module 16.

Pure standard library (Python 3.8+). No radio, no root, nothing is transmitted.
This script lets you practise the *config-building* half of a manual wireless
connection without any hardware:

  * psk      - derive the 256-bit PSK from an SSID + passphrase, exactly the way
               `wpa_passphrase` does (PBKDF2-HMAC-SHA1, 4096 iterations, 32 bytes).
  * build    - emit a complete wpa_supplicant.conf network block for an
               open / WPA2-PSK / WPA2-Enterprise / hidden network.
  * validate - lint an existing wpa_supplicant.conf for the common mistakes
               that stop a manual connection from completing.
  * flag     - derive the lab flag from the lab WPA2-PSK credentials.

Everything is deterministic: the same inputs always produce the same output,
so the worked answers in ../answers/ will match yours byte for byte.

Examples
--------
  python3 build_wpa_conf.py psk PEN210-LAB 'WirelessLab2026!'
  python3 build_wpa_conf.py build --type psk  --ssid PEN210-LAB --passphrase 'WirelessLab2026!'
  python3 build_wpa_conf.py build --type open --ssid PEN210-OPEN
  python3 build_wpa_conf.py build --type hidden --ssid PEN210-HIDDEN --passphrase 'HiddenNode_77'
  python3 build_wpa_conf.py build --type enterprise --ssid PEN210-CORP \\
        --identity labuser --password 'R@dius_pw1' --ca-cert /etc/ssl/certs/lab-ca.pem
  python3 build_wpa_conf.py validate samples/wpa2-psk.conf
  python3 build_wpa_conf.py flag
"""
import argparse
import hashlib
import re
import sys

HEADER = (
    "ctrl_interface=/run/wpa_supplicant\n"
    "ctrl_interface_group=0\n"
    "update_config=1\n"
    "country=US\n"
)

# Lab WPA2-PSK credentials. The flag is derived from the derived PSK, so you can
# only produce it by deriving the key correctly (you cannot grep it from a file).
LAB_SSID = "PEN210-LAB"
LAB_PASSPHRASE = "WirelessLab2026!"


def derive_psk(ssid: str, passphrase: str) -> str:
    """Return the 64-hex-char PSK, identical to `wpa_passphrase <ssid> <pass>`."""
    if not (8 <= len(passphrase) <= 63):
        raise ValueError("WPA2-PSK passphrase must be 8..63 characters")
    dk = hashlib.pbkdf2_hmac("sha1", passphrase.encode(), ssid.encode(), 4096, 32)
    return dk.hex()


def block_open(ssid: str) -> str:
    return (
        "network={\n"
        f'\tssid="{ssid}"\n'
        "\tkey_mgmt=NONE\n"
        "}\n"
    )


def block_psk(ssid: str, passphrase: str, hidden: bool = False) -> str:
    psk = derive_psk(ssid, passphrase)
    lines = ["network={", f'\tssid="{ssid}"']
    if hidden:
        lines.append("\tscan_ssid=1")
    lines += [
        "\tkey_mgmt=WPA-PSK",
        "\tproto=RSN",
        "\tpairwise=CCMP",
        "\tgroup=CCMP",
        f"\t# PSK derived from passphrase {passphrase!r} via PBKDF2(ssid,4096)",
        f"\tpsk={psk}",
        "}",
    ]
    return "\n".join(lines) + "\n"


def block_enterprise(ssid: str, identity: str, password: str, ca_cert: str) -> str:
    return (
        "network={\n"
        f'\tssid="{ssid}"\n'
        "\tkey_mgmt=WPA-EAP\n"
        "\tproto=RSN\n"
        "\tpairwise=CCMP\n"
        "\teap=PEAP\n"
        f'\tidentity="{identity}"\n'
        f'\tpassword="{password}"\n'
        f'\tca_cert="{ca_cert}"\n'
        '\taltsubject_match="DNS:radius.pen210.lab"\n'
        '\tphase2="auth=MSCHAPV2"\n'
        "}\n"
    )


def cmd_psk(args):
    print(f"psk={derive_psk(args.ssid, args.passphrase)}")


def cmd_build(args):
    sys.stdout.write(HEADER + "\n")
    if args.type == "open":
        sys.stdout.write(block_open(args.ssid))
    elif args.type == "psk":
        _need(args, "passphrase")
        sys.stdout.write(block_psk(args.ssid, args.passphrase, hidden=False))
    elif args.type == "hidden":
        _need(args, "passphrase")
        sys.stdout.write(block_psk(args.ssid, args.passphrase, hidden=True))
    elif args.type == "enterprise":
        _need(args, "identity")
        _need(args, "password")
        _need(args, "ca_cert")
        sys.stdout.write(block_enterprise(args.ssid, args.identity, args.password, args.ca_cert))


def _need(args, field):
    if getattr(args, field, None) in (None, ""):
        sys.exit(f"error: --{field.replace('_', '-')} is required for --type {args.type}")


# ---- validator -------------------------------------------------------------

def cmd_validate(args):
    try:
        text = open(args.file, encoding="utf-8").read()
    except OSError as exc:
        sys.exit(f"error: {exc}")

    problems, notes = [], []

    if "ctrl_interface" not in text:
        notes.append("no ctrl_interface= set; wpa_cli will not be able to talk to the daemon")

    blocks = re.findall(r"network=\{(.*?)\}", text, re.S)
    if not blocks:
        problems.append("no network={...} block found")

    for i, body in enumerate(blocks, 1):
        kv = dict(re.findall(r"^\s*([A-Za-z0-9_]+)\s*=\s*(.*?)\s*$", body, re.M))
        tag = f"network #{i}"

        if "ssid" not in kv:
            problems.append(f"{tag}: missing ssid")

        km = kv.get("key_mgmt", "")
        if km == "":
            notes.append(f"{tag}: no key_mgmt (defaults to WPA-PSK/WPA-EAP; be explicit)")

        if "WPA-PSK" in km:
            if "psk" not in kv:
                problems.append(f"{tag}: WPA-PSK network has no psk")
            else:
                psk = kv["psk"]
                if not psk.startswith('"'):  # raw 64-hex form
                    if not re.fullmatch(r"[0-9a-fA-F]{64}", psk):
                        problems.append(f"{tag}: psk is not 64 hex chars and not a quoted passphrase")
                else:  # quoted passphrase form
                    pw = psk.strip('"')
                    if not (8 <= len(pw) <= 63):
                        problems.append(f"{tag}: quoted PSK passphrase must be 8..63 chars (got {len(pw)})")

        if km == "NONE" and "psk" in kv:
            problems.append(f"{tag}: open network (key_mgmt=NONE) must not carry a psk")

        if "WPA-EAP" in km:
            for req in ("eap", "identity"):
                if req not in kv:
                    problems.append(f"{tag}: WPA-EAP network missing {req}")
            if "ca_cert" not in kv:
                notes.append(f"{tag}: WPA-EAP without ca_cert - the client will NOT validate the "
                             "RADIUS server cert (evil-twin risk, see Module 10/11)")

        ssid_val = kv.get("ssid", "")
        if ssid_val and not ssid_val.startswith('"') and not re.fullmatch(r"[0-9a-fA-F]+", ssid_val):
            problems.append(f"{tag}: ssid must be quoted (\"name\") or raw hex")

        # hidden-SSID heuristic
        if kv.get("scan_ssid") == "1":
            notes.append(f"{tag}: scan_ssid=1 set (correct for a hidden/non-broadcast SSID)")

    for n in notes:
        print(f"[note] {n}")
    for p in problems:
        print(f"[FAIL] {p}")
    if not problems:
        print(f"[OK] {args.file}: no blocking errors ({len(blocks)} network block(s))")
        return 0
    return 1


def cmd_flag(args):
    psk = derive_psk(LAB_SSID, LAB_PASSPHRASE)
    print(f"ssid       = {LAB_SSID}")
    print(f"passphrase = {LAB_PASSPHRASE}")
    print(f"psk        = {psk}")
    print(f"flag       = OSWP210{{psk_{psk[:12]}}}")


def main(argv=None):
    p = argparse.ArgumentParser(description="offline wpa_supplicant.conf helper (PEN-210 M16)")
    sub = p.add_subparsers(dest="cmd", required=True)

    sp = sub.add_parser("psk", help="derive PSK from ssid + passphrase (like wpa_passphrase)")
    sp.add_argument("ssid")
    sp.add_argument("passphrase")
    sp.set_defaults(func=cmd_psk)

    sb = sub.add_parser("build", help="emit a wpa_supplicant.conf")
    sb.add_argument("--type", required=True, choices=["open", "psk", "enterprise", "hidden"])
    sb.add_argument("--ssid", required=True)
    sb.add_argument("--passphrase")
    sb.add_argument("--identity")
    sb.add_argument("--password")
    sb.add_argument("--ca-cert", dest="ca_cert")
    sb.set_defaults(func=cmd_build)

    sv = sub.add_parser("validate", help="lint a wpa_supplicant.conf")
    sv.add_argument("file")
    sv.set_defaults(func=cmd_validate)

    sf = sub.add_parser("flag", help="print the lab flag derived from the lab PSK")
    sf.set_defaults(func=cmd_flag)

    args = p.parse_args(argv)
    rc = args.func(args)
    sys.exit(rc or 0)


if __name__ == "__main__":
    main()
