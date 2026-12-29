#!/usr/bin/env python3
"""AES-256-GCM seal/unseal (build inputs and outputs). Key from $XITV_KEY."""
import os, sys
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC = b"XSEA1"

def key(secret: bytes, salt: bytes) -> bytes:
    return PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=200000).derive(secret)

def enc(src: str, dst: str, secret: bytes) -> None:
    data = open(src, "rb").read()
    salt, nonce = os.urandom(16), os.urandom(12)
    ct = AESGCM(key(secret, salt)).encrypt(nonce, data, MAGIC)
    open(dst, "wb").write(MAGIC + salt + nonce + ct)

def dec(src: str, dst: str, secret: bytes) -> None:
    raw = open(src, "rb").read()
    if raw[:5] != MAGIC:
        sys.exit("seal.py: not a sealed file")
    salt, nonce, ct = raw[5:21], raw[21:33], raw[33:]
    open(dst, "wb").write(AESGCM(key(secret, salt)).decrypt(nonce, ct, MAGIC))

if __name__ == "__main__":
    mode, src, dst = sys.argv[1], sys.argv[2], sys.argv[3]
    secret = os.environ["XITV_KEY"].encode()
    (enc if mode == "enc" else dec)(src, dst, secret)
    print(mode, src, "->", dst, os.path.getsize(dst), "bytes")
