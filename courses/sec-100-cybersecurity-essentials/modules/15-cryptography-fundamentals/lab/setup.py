#!/usr/bin/env python3
"""SEC-100 Module 15 lab data generator.

Produces the derived cryptographic artifacts the exercises need, from the static
input files already in data/. Run it once before you start (the Docker container
runs it automatically at startup). It is safe to re-run; it overwrites its own
outputs and never touches your answers.

What it writes into data/:
  artifact.sha256        published digest of the authentic artifact.bin (Ex 1)
  hmac.key               32-byte shared secret for the HMAC exercise (Ex 3)
  order.hmac             the HMAC tag the "sender" issued for order.txt (Ex 3)
  hashes.txt             password hashes to crack: fast, salted, slow KDF (Ex 4)
  signer_pub.pem         RSA public key for signature verification (Ex 5)
  release.sig            signature over release.txt (Ex 5)
  vault.bin              AES-256-GCM encrypted capstone flag (Ex 6)

Run isolated if you like:  python3 -I setup.py
"""
import hashlib
import hmac
import os
import secrets

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, "data")

# --- Plaintexts used by the exercises. All three passwords are present in
#     data/wordlist.txt so the cracking exercise is solvable offline. -----------
PW_FAST = b"sunflower42"          # Ex 4: unsalted fast SHA-256
PW_SALTED = b"brass-kettle-9"     # Ex 4: salted fast SHA-256
PW_SLOW = b"violet-sunset"        # Ex 4: slow KDF (PBKDF2)
VAULT_PASSWORD = b"correct-horse-staple"   # Ex 6: capstone (given to you in README)
VAULT_FLAG = b"FLAG{authenticated_encryption_wins}"


def write(name, data, mode="wb"):
    path = os.path.join(DATA, name)
    with open(path, mode) as fh:
        fh.write(data)
    return path


def read_bytes(name):
    with open(os.path.join(DATA, name), "rb") as fh:
        return fh.read()


def gen_integrity():
    """Ex 1: publish the SHA-256 digest of the authentic artifact."""
    digest = hashlib.sha256(read_bytes("artifact.bin")).hexdigest()
    write("artifact.sha256", f"{digest}  artifact.bin\n".encode())


def gen_hmac():
    """Ex 3: issue an HMAC-SHA256 tag over the legitimate order."""
    key = secrets.token_bytes(32)
    write("hmac.key", key)
    tag = hmac.new(key, read_bytes("order.txt"), hashlib.sha256).hexdigest()
    write("order.hmac", (tag + "\n").encode())


def gen_password_hashes():
    """Ex 4: three stored-password formats, worst to best."""
    lines = [
        "# Three stored password records. Recover each plaintext using data/wordlist.txt.",
        "# Formats:",
        "#   fast:sha256:<hex>                         hex = sha256(password)",
        "#   salted:sha256:<salthex>:<hex>             hex = sha256(salt_bytes + password)",
        "#   slow:pbkdf2_sha256:<iters>:<salthex>:<hex>  hex = pbkdf2_hmac('sha256', pw, salt, iters)",
        "",
    ]
    # fast / unsalted
    lines.append("fast:sha256:" + hashlib.sha256(PW_FAST).hexdigest())
    # salted
    salt_s = secrets.token_bytes(16)
    h_s = hashlib.sha256(salt_s + PW_SALTED).hexdigest()
    lines.append(f"salted:sha256:{salt_s.hex()}:{h_s}")
    # slow KDF (bounded iteration count so the lab stays quick but is clearly slower)
    iters = 120_000
    salt_k = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", PW_SLOW, salt_k, iters)
    lines.append(f"slow:pbkdf2_sha256:{iters}:{salt_k.hex()}:{dk.hex()}")
    write("hashes.txt", ("\n".join(lines) + "\n").encode())


def gen_signature():
    """Ex 5: sign release.txt with a fresh RSA key; publish only the public key."""
    priv = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    sig = priv.sign(
        read_bytes("release.txt"),
        padding.PKCS1v15(),          # matches `openssl dgst -sha256 -verify`
        hashes.SHA256(),
    )
    write("release.sig", sig)
    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    write("signer_pub.pem", pub_pem)


def gen_vault():
    """Ex 6: AES-256-GCM encrypt the capstone flag under a password-derived key.

    Layout of vault.bin:  salt(16) || nonce(12) || ciphertext+tag
    Key = PBKDF2-HMAC-SHA256(password, salt, 200000, 32).
    """
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(12)
    key = hashlib.pbkdf2_hmac("sha256", VAULT_PASSWORD, salt, 200_000, dklen=32)
    ct = AESGCM(key).encrypt(nonce, VAULT_FLAG, None)
    write("vault.bin", salt + nonce + ct)


def main():
    if not os.path.isdir(DATA):
        raise SystemExit(f"[!] data directory not found: {DATA}")
    gen_integrity()
    gen_hmac()
    gen_password_hashes()
    gen_signature()
    gen_vault()
    print("[+] Lab data generated in data/. You are ready to start the exercises.")


if __name__ == "__main__":
    main()
