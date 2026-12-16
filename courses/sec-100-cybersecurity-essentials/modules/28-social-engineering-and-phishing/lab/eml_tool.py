#!/usr/bin/env python3
"""
eml_tool.py - a small, offline .eml inspector for SEC-100 Module 28.

Python standard library only. It NEVER touches the network and NEVER opens,
renders, or follows any link or attachment. It only reads and prints facts about
the message file you point it at, so you can analyse it the way an analyst would.

This tool does NOT tell you whether a message is phishing, and it does NOT list
the "indicators" for you - that is your job. It just surfaces the raw facts:
headers, authentication results, the From/Reply-To/Return-Path addresses, every
URL in the body, and any attachments.

Usage
-----
    python3 eml_tool.py summary      samples/s2_mailbox_full.eml
    python3 eml_tool.py headers      samples/s2_mailbox_full.eml
    python3 eml_tool.py auth         samples/s2_mailbox_full.eml
    python3 eml_tool.py links        samples/s2_mailbox_full.eml
    python3 eml_tool.py attachments  samples/s5_invoice_attachment.eml
    python3 eml_tool.py all          samples/s2_mailbox_full.eml

Tip: run with -I for an isolated interpreter, e.g.
    python3 -I eml_tool.py summary samples/s2_mailbox_full.eml
"""

import email
import email.utils
import re
import sys
from email import policy


def _load(path):
    with open(path, "rb") as fh:
        return email.message_from_binary_file(fh, policy=policy.default)


def _addr(value):
    """Return (display_name, email_address) for a header value, or ('', '')."""
    if not value:
        return ("", "")
    name, addr = email.utils.parseaddr(str(value))
    return (name, addr)


def _domain(addr):
    return addr.split("@", 1)[1].lower() if "@" in addr else ""


def parse_auth(msg):
    """Pull spf/dkim/dmarc results out of Authentication-Results, lowercased."""
    results = {"spf": "not-found", "dkim": "not-found", "dmarc": "not-found"}
    raw = " ".join(str(v) for v in msg.get_all("Authentication-Results", []))
    for key in results:
        m = re.search(rf"\b{key}=([a-zA-Z\-]+)", raw)
        if m:
            results[key] = m.group(1).lower()
    return results


def _text_bodies(msg):
    """Yield (content_type, decoded_text) for text/* parts (not attachments)."""
    for part in msg.walk():
        if part.get_content_maintype() != "text":
            continue
        disp = (part.get("Content-Disposition") or "").lower()
        if "attachment" in disp:
            continue
        try:
            yield part.get_content_type(), part.get_content()
        except Exception:
            payload = part.get_payload(decode=True) or b""
            yield part.get_content_type(), payload.decode("utf-8", "replace")


URL_RE = re.compile(r"""https?://[^\s"'<>)\]]+""", re.IGNORECASE)
HREF_RE = re.compile(r"""<a\b[^>]*\bhref\s*=\s*["']([^"']+)["'][^>]*>(.*?)</a>""",
                     re.IGNORECASE | re.DOTALL)


def find_links(msg):
    """Return a list of dicts: {href, anchor_text, mismatch} plus bare URLs."""
    links = []
    for ctype, body in _text_bodies(msg):
        if ctype == "text/html":
            for href, anchor in HREF_RE.findall(body):
                anchor_text = re.sub(r"<[^>]+>", "", anchor).strip()
                anchor_urls = URL_RE.findall(anchor_text)
                mismatch = bool(anchor_urls) and anchor_urls[0].rstrip("/") != href.rstrip("/")
                links.append({"href": href, "anchor": anchor_text, "mismatch": mismatch})
            # also catch any bare URLs not inside an anchor
            stripped = re.sub(r"<a\b.*?</a>", "", body, flags=re.IGNORECASE | re.DOTALL)
            for url in URL_RE.findall(stripped):
                links.append({"href": url, "anchor": "", "mismatch": False})
        else:
            for url in URL_RE.findall(body):
                links.append({"href": url, "anchor": "", "mismatch": False})
    return links


def find_attachments(msg):
    out = []
    for part in msg.walk():
        disp = (part.get("Content-Disposition") or "").lower()
        fname = part.get_filename()
        if "attachment" in disp or fname:
            payload = part.get_payload(decode=True) or b""
            out.append({
                "filename": fname or "(no name)",
                "content_type": part.get_content_type(),
                "size": len(payload),
            })
    return out


def cmd_headers(msg, _path):
    for h in ("From", "Reply-To", "Return-Path", "To", "Subject", "Date", "Message-ID"):
        v = msg.get(h)
        if v is not None:
            print(f"{h}: {v}")
    print("\n-- parsed addresses --")
    for h in ("From", "Reply-To", "Return-Path"):
        name, addr = _addr(msg.get(h))
        if addr or name:
            print(f"{h:12s} display={name!r:30s} address={addr!r:40s} domain={_domain(addr)}")


def cmd_auth(msg, _path):
    res = parse_auth(msg)
    print("Authentication results (as recorded by the receiving mail server):")
    for k in ("spf", "dkim", "dmarc"):
        print(f"  {k.upper():6s} = {res[k]}")
    print("\nReminder: 'pass' only proves the message really came from the domain in")
    print("the envelope/From - it does NOT prove the domain is trustworthy. A")
    print("look-alike domain can pass SPF/DKIM/DMARC for itself.")


def cmd_links(msg, _path):
    links = find_links(msg)
    if not links:
        print("No URLs found in the body.")
        return
    print("URLs found in the body (NOT visited):")
    for i, lk in enumerate(links, 1):
        print(f"  [{i}] href   : {lk['href']}")
        if lk["anchor"]:
            print(f"      shown  : {lk['anchor']}")
        if lk["mismatch"]:
            print("      WARNING: the displayed URL does not match the real href")


def cmd_attachments(msg, _path):
    atts = find_attachments(msg)
    if not atts:
        print("No attachments.")
        return
    print("Attachments (NOT opened):")
    for a in atts:
        print(f"  {a['filename']}  [{a['content_type']}, {a['size']} bytes]")


def cmd_summary(msg, path):
    print(f"=== {path} ===")
    cmd_headers(msg, path)
    print()
    cmd_auth(msg, path)
    print()
    cmd_links(msg, path)
    print()
    cmd_attachments(msg, path)


def cmd_all(msg, path):
    cmd_summary(msg, path)


COMMANDS = {
    "headers": cmd_headers,
    "auth": cmd_auth,
    "links": cmd_links,
    "attachments": cmd_attachments,
    "summary": cmd_summary,
    "all": cmd_all,
}


def main(argv):
    if len(argv) != 3 or argv[1] not in COMMANDS:
        print(__doc__)
        print("commands:", ", ".join(sorted(COMMANDS)))
        return 2
    cmd, path = argv[1], argv[2]
    try:
        msg = _load(path)
    except FileNotFoundError:
        print(f"file not found: {path}")
        return 2
    COMMANDS[cmd](msg, path)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
