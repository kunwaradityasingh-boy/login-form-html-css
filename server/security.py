"""Cryptographic helpers and strict server-side input validation."""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets

EMAIL_REGEX = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]{2,}$")
USERNAME_REGEX = re.compile(r"^[a-zA-Z0-9._-]{3,30}$")

SCRYPT_N = 2**14  # 16384: memory-hard while remaining fast (~30-60ms) in pure stdlib
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_DKLEN = 32


def hash_password(password: str, salt_hex: str | None = None) -> tuple[str, str]:
    """Derive a salted scrypt password hash and return (salt_hex, hash_hex)."""
    if salt_hex is None:
        salt_bytes = secrets.token_bytes(16)
        salt_hex = salt_bytes.hex()
    else:
        salt_bytes = bytes.fromhex(salt_hex)

    derived = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt_bytes,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        dklen=SCRYPT_DKLEN,
    )
    return salt_hex, derived.hex()


def verify_password(password: str, salt_hex: str, expected_hash_hex: str) -> bool:
    """Verify a password against its stored scrypt salt and hash in constant time."""
    if not password or not salt_hex or not expected_hash_hex:
        return False
    _, candidate_hex = hash_password(password, salt_hex)
    return hmac.compare_digest(candidate_hex, expected_hash_hex)


def generate_token(nbytes: int = 32) -> str:
    """Generate a URL-safe cryptographically random token."""
    return secrets.token_urlsafe(nbytes)


def hash_token(token: str) -> str:
    """Hash session or reset tokens with SHA-256 before database storage."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def validate_username(value: str) -> str | None:
    """Return an error message if username is invalid, else None."""
    trimmed = value.strip()
    if not trimmed:
        return "Please choose a username."
    if not USERNAME_REGEX.fullmatch(trimmed):
        return "Use 3-30 characters (letters, numbers, ., _, -)."
    return None


def validate_email(value: str) -> str | None:
    """Return an error message if email is invalid, else None."""
    trimmed = value.strip()
    if not trimmed or len(trimmed) > 254:
        return "Please enter a valid email address."
    if not EMAIL_REGEX.fullmatch(trimmed):
        return "Please enter a valid email address."
    return None


def validate_login_identifier(value: str) -> str | None:
    """Return an error message if login username/email is invalid, else None."""
    trimmed = value.strip()
    if not trimmed or len(trimmed) > 254:
        return "Please enter your username or email."
    if "@" in trimmed:
        return validate_email(trimmed)
    if len(trimmed) < 3 or len(trimmed) > 30:
        return "Username must be between 3 and 30 characters."
    return None


def validate_password_strength(value: str) -> str | None:
    """Enforce strong password rules on the server during registration/reset."""
    if not value:
        return "Please create a password."
    if len(value) < 8 or len(value) > 128:
        return "Password must be 8-128 characters."
    if not re.search(r"[A-Z]", value) or not re.search(r"\d", value):
        return "Include at least 1 uppercase letter and 1 number."
    return None
