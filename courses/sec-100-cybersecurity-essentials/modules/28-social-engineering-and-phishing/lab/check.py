#!/usr/bin/env python3
"""
check.py - self-grader for SEC-100 Module 28 (Social Engineering and Phishing).

Standard library only. It never touches the network. It only reads the .eml
files in ./samples/ and grades the answers you type on the command line.

Samples are referred to by short id (s1..s6), matching the files:
    s1 -> samples/s1_newsletter.eml
    s2 -> samples/s2_mailbox_full.eml
    s3 -> samples/s3_ceo_wire.eml
    s4 -> samples/s4_password_reset.eml
    s5 -> samples/s5_invoice_attachment.eml
    s6 -> samples/s6_mfa_verify.eml

Subcommands
-----------
  status
        List the sample files and whether they are present.

  classify  <id>  <phish|legit>
        Record your verdict for one sample, e.g.
            python3 check.py classify s2 phish

  auth  <id>  spf=<r>  dkim=<r>  dmarc=<r>
        Check that you read the Authentication-Results correctly, e.g.
            python3 check.py auth s2 spf=fail dkim=none dmarc=fail
        (use eml_tool.py auth <file> to read them first).

  indicators  <id>  <csv-of-codes>
        Check your phishing-indicator list for one sample, e.g.
            python3 check.py indicators s2 lookalike-domain,mismatched-link,urgency,spf-fail,dmarc-fail,credential-harvest
        For a legitimate message submit exactly:  none
        Valid codes are listed by:  python3 check.py vocab

  url  <id>  <defanged-url>
        Submit the malicious URL you extracted, DEFANGED, e.g.
            python3 check.py url s2 "hxxp://account-northwind-trading[.]example/owa/session/renew?u=jdoe"
        The URL must actually be defanged (contain hxxp and/or [.] style tokens).
        Getting s2 right recovers the planted marker.

  vocab
        Print the controlled vocabulary of indicator codes.

The expected answers are stored only as salted hashes, so reading this file does
not hand you the solution - you still have to analyse the messages.
"""

import argparse
import hashlib
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SAMPLES = os.path.join(HERE, "samples")
SALT = "sec100-m28"
MARKER = "FLAG-SEC100-M28-PHISH-URL-7D21A4"

FILES = {
    "s1": "s1_newsletter.eml",
    "s2": "s2_mailbox_full.eml",
    "s3": "s3_ceo_wire.eml",
    "s4": "s4_password_reset.eml",
    "s5": "s5_invoice_attachment.eml",
    "s6": "s6_mfa_verify.eml",
}

VOCAB = [
    "lookalike-domain", "display-name-spoof", "reply-to-mismatch", "mismatched-link",
    "urgency", "generic-greeting", "credential-harvest", "suspicious-attachment",
    "unusual-request", "secrecy", "brand-impersonation", "spf-fail", "dkim-missing",
    "dmarc-fail", "none",
]

CLASSIFY_HASHES = {
    "s1": "21d4ee8c59ca64292a5ff6cfc8c59c5d0870872fad545b6e96d46b271d680e58",
    "s2": "7cf6401a6527792a19366cdc81874efd896499cc0aa2e3d569b2fbcb995d27a9",
    "s3": "bc0201fc8e6b4869d38a2b35e7210f370e58e2cb858388d09197e5a5e03bdeef",
    "s4": "931f85800424b95d3b21f0a5312b53a9e0202e44585feae7d1126bed051ebc30",
    "s5": "7c7cd527dca5ffca3e8c30445c1984751f0176afec4e458aed2e2a1633812a0b",
    "s6": "e5c1cd4544329352691d589d2e25ce0e86fc68b973a84128e87e3c0a5b92b1c8",
}

AUTH_HASHES = {
    "s1": "1e485fa56aaa703bcc70cce43c3d07daa4afb4481c89c8f4b174ddf2892a5dc6",
    "s2": "8cb54453ee53f282c42dda4424c14d6291c9d355c3c62cc1d1c76bb12178a9cd",
    "s3": "a84596a7eb2e823b23d60c0dac135f54fef46df1a35990737eb482515870649c",
    "s4": "ea743faf4703054fade9e8b7d8874da4f6d9660bfe086d3b11295850db89b756",
    "s5": "948ef8cf8e720d06af5580cb075c33e1740649eef77b7da87ffd18b84211cf7d",
    "s6": "e0ba5c34783f63dda02f8a695ef41abe07e24b53cbc33db5ccc4d95e33874663",
}

REQUIRED_HASHES = {
    "s1": {"36685a8c7f4168c5568dd7b5f9e9a5fbe2325ddb7d51b926939066b16ce12668"},
    "s2": {"9eef7cd25f22c719a5be8cd291596b268d9b16a2693833001e63adfd1629ea7f", "7e3247f1c3ec5d97fb6a4632ad0cf4d76e97bff7b38403826e276c7eef6a7d63", "020d95e38e72c34eb74454b84afecf7542fcc000c87c15d25bdfaf813930a94f", "39b06ee958d7072285a31a39b9336e439b916a4678c55079db090ec2a8ae96b9", "fe9b64af12fa26c96962396bd1f9d9da1dea464cd7cca51b4d57e5672a77444d", "86e3beb4277198f6d76c2feaff34228795a2994391499f8ebae538720abc7933"},
    "s3": {"c3a329675e92e99385d7b650531d1b2b509d935d13860a83730218fecafba30d", "007868374dc18658a571f97cfde0845c25851f9df46139afac579d473ec0f4d6", "01bca1f9bada9b0aba23b3aa5d8098beaad07ba6907ec3ac6d421239350ca486", "9f88c9a937bab6859876b87d11cf73abd215c8c59df2f468b77be42d7c01ed56"},
    "s4": {"27d5e10528abbc3f45cf3460f7f13eb7d44f2c8e3d29256916000977910486f4"},
    "s5": {"a6eed81e90dd1fead1e4f2f6d807c1218f8aa58bce91cf7dd2a7d0e9bd109bd4", "3eb4ab3d081d59967f511b1895bb6435e2fd28290aef8d1ae9ec9919e33fdb55", "1c05ed1c6238a25a6edfefb8f1f23cbea916c1ae54de1820b2b4c353705b35c9"},
    "s6": {"d0acb9299529dfd1a1f2c49795b6b3d85eedda741c9654785ab17bfb9ef317da", "601ac630d9ca47dba449545a00dc32d5e0ac9a5a80d0154be3769677a04c7a95", "d59103eceb69717d97c40117eec9ffae7e08eaddc592597e8c4b5e9e435bcc13", "6fe17bd7579f46aea92b5825b6fb84615043622a08b51f43663b10713731fa18", "fde68be5a1180c2c146a38fd2b9c83e4d9ec1c5e9046a85251c497a07ff4e016"},
}

FORBIDDEN_HASHES = {
    "s1": set(),
    "s2": {"3e3cba5a80a5309a81aeb192a66647c95166df9504cab5712b3be0264b5dd601", "83056655cf1036e81c40bcc18b72f7211d17f4725d0df2147a8dae19e3ef2078", "dd582c817e530a6a40a925142932159d0946a547e1cd62939e3fd687bf6aa684", "3ae074c6d003e7afb1e2c755275464b6eb51d9286faf302e18a474d2883771a8", "8524afb4421594aee6e84570c3976be74536d7ac6e2296e8f560f6e25d781475", "ccfd5417a01d1477ebd1f0b3ac2ac0e80639855119b38c35b39255a038975d7a"},
    "s3": {"514835f80d586d3056a071a70ee2f19d88c684316209f748fc45acac62406e89", "eff31f708c022366775e474e0cfc89829ac3bf78b5e7d14adf680dc6fbb5cf61", "0845a0862612812800aacdc6814b303026a23fffe3cf992399fe5ab3808516d2", "777569c3d5e1831b4d2fb41deafca62e9da61d7cf3afbcef697ca365b7b4fa7c", "cfdfd945986df1e7ac0ad41436dd9de1eba05d3108d04221ed5a108f6471cc9a", "25469dc50718937c8e0e51c349951cdc5136bef17024b5c4549cf876606fd882"},
    "s4": set(),
    "s5": {"4888e7b53695ddc8ca69afac4d4b10054bb19492cc85eb214cf39fdb511f0664", "bc1a67987e54b62e403d454643942db5a3116641bd466740ece787a699a05ce4", "6313ef8589d12de20162118e86e3cfe62317516c55ba58586b798865e4efe8b2", "e2a8c71c81d94314bc1ffdb42f5b0f003629d4c413eb053a599d284d8abd4bd4", "0bacc55b62df5cb8e4c4215009e83def4425a97888052aedbeee028c47485756", "0d4f9675cd858dc4b42dc0c94497c682173457fbb33969c33c46352f2027cf49", "58673422eef69818f1168cb70cf715f2d5c46a3f8be0886033ec172703c77af1"},
    "s6": {"ed5e363fc503be78c34836947551b09923a09fd5e76f4e5d792e4df8cf0700bf", "9c0a54f11e2f54582c30f4a9e1e86b551e5a615eb3d09a0667fd11227bccc132", "fa3ef43069c181f5deed7ba1d0970b207276793396a6100e2a3eee34f814557f", "3a3fe7bd4a8e7aaafa47f4cf77733c85b07a9cec8ccaf4b335cbaa577bd896c8", "c50821a2e89d58f9070622ff976c2d913fb7acf0bde95d152aa2f4fc4f4cb37a"},
}

URL_HASHES = {
    "s2": "67fe7a7cc958a9b699f4de7a3ddb25c69a6d1d08b068c207fa476a8094dadbf4",
    "s6": "348592adaa1fd6115af8854d5b5c24a56a0262694a14665ac913ee1ea87e7d35",
}

OK = "\033[32m[PASS]\033[0m" if sys.stdout.isatty() else "[PASS]"
NO = "\033[31m[FAIL]\033[0m" if sys.stdout.isatty() else "[FAIL]"


def _h(s):
    return hashlib.sha256((SALT + "|" + s).encode()).hexdigest()


def _check_id(sid):
    if sid not in FILES:
        sys.exit(f"unknown sample id {sid!r} (expected s1..s6)")


# --- refang: reverse common defang styles back to a plain URL ---------------
_DEFANG_TOKENS = ("hxxp", "[.]", "(.)", "{.}", "[dot]", "(dot)", "[://]")


def _looks_defanged(s):
    low = s.lower()
    return any(tok in low for tok in _DEFANG_TOKENS)


def _refang(s):
    out = s.strip().lower()
    for a, b in (
        ("[://]", "://"),
        ("hxxps", "https"), ("hxxp", "http"),
        ("[.]", "."), ("(.)", "."), ("{.}", "."),
        ("[dot]", "."), ("(dot)", "."), (" dot ", "."),
        ("[:]", ":"), ("[/]", "/"), ("[@]", "@"),
    ):
        out = out.replace(a, b)
    return out


def cmd_status(_a):
    for sid in sorted(FILES):
        path = os.path.join(SAMPLES, FILES[sid])
        mark = "ok" if os.path.exists(path) else "MISSING"
        print(f"  {sid}  {FILES[sid]:28s} {mark}")


def cmd_vocab(_a):
    print("Indicator codes (use these exact strings, comma-separated):")
    for v in VOCAB:
        print(f"  {v}")
    print('For a legitimate message submit exactly:  none')


def cmd_classify(a):
    _check_id(a.id)
    verdict = a.verdict.strip().lower()
    if verdict not in ("phish", "legit"):
        sys.exit("verdict must be 'phish' or 'legit'")
    if _h(f"classify|{a.id}|{verdict}") == CLASSIFY_HASHES[a.id]:
        print(f"{OK} {a.id}: '{verdict}' is correct.")
    else:
        print(f"{NO} {a.id}: '{verdict}' is not the expected verdict. Re-read the "
              "headers and body before deciding.")
        sys.exit(1)


def cmd_auth(a):
    _check_id(a.id)
    vals = {}
    for token in (a.spf, a.dkim, a.dmarc):
        if "=" not in token:
            sys.exit(f"bad argument {token!r} (use spf=..., dkim=..., dmarc=...)")
        k, v = token.split("=", 1)
        vals[k.strip().lower()] = v.strip().lower()
    # normalise a few synonyms
    syn = {"missing": "none", "soft-fail": "softfail", "soft_fail": "softfail",
           "notfound": "none", "not-found": "none"}
    for k in vals:
        vals[k] = syn.get(vals[k], vals[k])
    need = {"spf", "dkim", "dmarc"}
    if set(vals) != need:
        sys.exit(f"need exactly spf=, dkim=, dmarc= (got {sorted(vals)})")
    key = f"auth|{a.id}|spf={vals['spf']}|dkim={vals['dkim']}|dmarc={vals['dmarc']}"
    if _h(key) == AUTH_HASHES[a.id]:
        print(f"{OK} {a.id}: spf={vals['spf']} dkim={vals['dkim']} dmarc={vals['dmarc']} "
              "matches the recorded results.")
    else:
        print(f"{NO} {a.id}: those results do not match the Authentication-Results "
              "header. Read it with:  python3 eml_tool.py auth samples/"
              f"{FILES[a.id]}")
        sys.exit(1)


def cmd_indicators(a):
    _check_id(a.id)
    toks = {t.strip().lower() for t in a.codes.split(",") if t.strip()}
    if not toks:
        sys.exit("give at least one code, or 'none' for a legitimate message")
    unknown = toks - set(VOCAB)
    if unknown:
        print(f"{NO} unknown code(s): {', '.join(sorted(unknown))}. "
              "See:  python3 check.py vocab")
        sys.exit(1)

    required = REQUIRED_HASHES[a.id]
    forbidden = FORBIDDEN_HASHES[a.id]
    tok_hashes = {t: _h(f"ind|{a.id}|{t}") for t in toks}

    # legitimate messages: must be exactly {none}
    if _h(f"ind|{a.id}|none") in required:
        if toks == {"none"}:
            print(f"{OK} {a.id}: correct - this message is legitimate (no indicators).")
            return
        print(f"{NO} {a.id}: this message is legitimate; the expected answer is exactly "
              "'none'. If you flagged indicators, re-check whether they truly apply.")
        sys.exit(1)

    missing = [h for h in required if h not in tok_hashes.values()]
    present_forbidden = [t for t, h in tok_hashes.items() if h in forbidden]
    if "none" in toks:
        print(f"{NO} {a.id}: you listed 'none', but this message does have indicators.")
        sys.exit(1)
    if present_forbidden:
        print(f"{NO} {a.id}: these do not apply to this message: "
              f"{', '.join(sorted(present_forbidden))}. Re-read what the message "
              "actually shows (e.g. does it really have an attachment? did SPF fail?).")
        sys.exit(1)
    if missing:
        print(f"{NO} {a.id}: you are missing {len(missing)} core indicator(s). "
              "Look again at the sender domain, the links, the tone, and the "
              "authentication results.")
        sys.exit(1)
    print(f"{OK} {a.id}: indicator list is correct (all core indicators present).")


def cmd_url(a):
    _check_id(a.id)
    if a.id not in URL_HASHES:
        sys.exit(f"{a.id} has no gradeable malicious URL (try s2 or s6)")
    if not _looks_defanged(a.url):
        print(f"{NO} that URL is not defanged. Rewrite it so it cannot be clicked, "
              "e.g. turn http:// into hxxp:// and each . into [.] before submitting.")
        sys.exit(1)
    if _h(f"url|{_refang(a.url)}") == URL_HASHES[a.id]:
        print(f"{OK} {a.id}: correct malicious URL, properly defanged.")
        if a.id == "s2":
            print(f"       marker recovered -> {MARKER}")
    else:
        print(f"{NO} {a.id}: that is not the malicious URL for this sample. Use "
              f"'eml_tool.py links samples/{FILES[a.id]}' and pick the REAL href "
              "(the one the link actually points to, not the text shown).")
        sys.exit(1)


def build_parser():
    p = argparse.ArgumentParser(description="SEC-100 M28 lab self-grader")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("status", help="list sample files").set_defaults(func=cmd_status)
    sub.add_parser("vocab", help="print indicator codes").set_defaults(func=cmd_vocab)

    c = sub.add_parser("classify", help="phish vs legit verdict")
    c.add_argument("id")
    c.add_argument("verdict")
    c.set_defaults(func=cmd_classify)

    au = sub.add_parser("auth", help="check SPF/DKIM/DMARC reading")
    au.add_argument("id")
    au.add_argument("spf")
    au.add_argument("dkim")
    au.add_argument("dmarc")
    au.set_defaults(func=cmd_auth)

    i = sub.add_parser("indicators", help="check indicator list")
    i.add_argument("id")
    i.add_argument("codes")
    i.set_defaults(func=cmd_indicators)

    u = sub.add_parser("url", help="submit the defanged malicious URL")
    u.add_argument("id")
    u.add_argument("url")
    u.set_defaults(func=cmd_url)
    return p


if __name__ == "__main__":
    args = build_parser().parse_args()
    args.func(args)
