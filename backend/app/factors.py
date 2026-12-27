"""TOTP enrollment with one-use offline recovery and session invalidation."""

import os, secrets, time
import pyotp
from cryptography.fernet import Fernet, InvalidToken
from fastapi import HTTPException
from .store import rows, digest


def cipher():
    try:
        return Fernet(os.environ["TS_MFA_KEY"].encode())
    except (KeyError, ValueError):
        raise HTTPException(503, "Configure TS_MFA_KEY with setup.py before enrollment")


def verify(secret, code, previous=-1):
    if not code.isascii() or len(code) != 6 or not code.isdigit():
        return None
    try:
        totp = pyotp.TOTP(cipher().decrypt(secret.encode()).decode())
    except InvalidToken:
        raise HTTPException(503, "Restore the matching MFA encryption key")
    step = int(time.time() // 30)
    for counter in (step, step - 1, step + 1):
        if counter > previous and secrets.compare_digest(totp.at(counter * 30), code):
            return counter
    return None


def revoke(s, name, keep=None):
    for session in rows(s, "session"):
        if session.data["name"] == name and session is not keep:
            s.delete(session)


def codes():
    values = [secrets.token_hex(16) for _ in range(6)]
    return values, [digest(v.encode()) for v in values]
