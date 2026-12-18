#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""Password hashing and TOTP helpers used by the *correct* (secure) endpoints.

Secure coding practices demonstrated here:
  - PBKDF2-HMAC-SHA256 with a per-user random salt and a high iteration count.
  - Constant-time comparison (hmac.compare_digest) to avoid timing oracles.
  - TOTP second factor (RFC 6238) for the 2FA challenge.
"""

import hashlib
import hmac
import os

import pyotp

ALGO = "pbkdf2_sha256"
ITERATIONS = 200_000


def hash_password(password: str, salt: bytes | None = None) -> tuple[str, str]:
    """Return (stored_string, salt_hex). stored_string is self-describing."""
    if salt is None:
        salt = os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, ITERATIONS)
    stored = f"{ALGO}${ITERATIONS}${salt.hex()}${dk.hex()}"
    return stored, salt.hex()


def verify_password(stored: str, password: str) -> bool:
    """Verify a password against a stored pbkdf2 string, in constant time."""
    try:
        algo, iters, salt_hex, hash_hex = stored.split("$")
        if algo != ALGO:
            return False
        salt = bytes.fromhex(salt_hex)
        dk = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), salt, int(iters)
        )
        return hmac.compare_digest(dk.hex(), hash_hex)
    except (ValueError, AttributeError):
        return False


def new_totp_secret() -> str:
    return pyotp.random_base32()


def verify_totp(secret: str, code: str) -> bool:
    if not secret or not code:
        return False
    # valid_window=1 tolerates small clock drift (±30s)
    return pyotp.TOTP(secret).verify(code.strip(), valid_window=1)


def provisioning_uri(secret: str, username: str) -> str:
    return pyotp.TOTP(secret).provisioning_uri(
        name=username, issuer_name="DDSS-PA2"
    )
