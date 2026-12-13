"""Cryptographic helpers, RFC 6238 TOTP 2FA, sliding-window rate limiter, and validation."""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
import struct
import threading
import time
from collections import deque
from urllib.parse import quote

EMAIL_REGEX = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]{2,}$")
USERNAME_REGEX = re.compile(r"^[a-zA-Z0-9._-]{3,30}$")
TOTP_CODE_REGEX = re.compile(r"^\d{6}$")

SCRYPT_N = 2**14  # 16384: memory-hard while remaining fast (~30-60ms) in pure stdlib
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_DKLEN = 32


class RateLimiter:
    """Thread-safe sliding-window rate limiter keyed by IP/route bucket."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._hits: dict[str, deque[float]] = {}

    def check(self, key: str, limit: int, window_seconds: int) -> int:
        """Record a request hit and return 0 if allowed, or retry-after seconds if blocked."""
        now = time.monotonic()
        cutoff = now - window_seconds
        with self._lock:
            bucket = self._hits.setdefault(key, deque())
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()

            if len(bucket) >= limit:
                oldest = bucket[0]
                retry_after = max(1, int(window_seconds - (now - oldest)) + 1)
                return retry_after

            bucket.append(now)

            # Bound memory growth if many distinct keys accumulate
            if len(self._hits) > 5000:
                stale_keys = [
                    k for k, q in self._hits.items() if not q or q[-1] <= cutoff
                ]
                for stale in stale_keys:
                    del self._hits[stale]

            return 0

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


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
    """Hash session, MFA, recovery, or reset tokens with SHA-256 before DB storage."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


# ---- RFC 6238 TOTP (Google/Microsoft Authenticator compatible) ----


def generate_totp_secret() -> str:
    """Generate a 160-bit Base32 secret (no padding) for authenticator apps."""
    raw = secrets.token_bytes(20)
    return base64.b32encode(raw).decode("ascii").rstrip("=")


def compute_totp_code(secret_b32: str, time_step: int) -> str:
    """Compute a 6-digit HMAC-SHA1 TOTP code for a given 30-second time step."""
    padded = secret_b32.upper() + "=" * ((8 - len(secret_b32) % 8) % 8)
    key = base64.b32decode(padded, casefold=True)
    msg = struct.pack(">Q", time_step)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    binary = (
        ((digest[offset] & 0x7F) << 24)
        | (digest[offset + 1] << 16)
        | (digest[offset + 2] << 8)
        | digest[offset + 3]
    )
    return str(binary % 1_000_000).zfill(6)


def verify_totp_code(
    secret_b32: str,
    code: str,
    last_used_step: int = -1,
    window: int = 1,
    now_ts: int | None = None,
) -> int | None:
    """Verify 6-digit TOTP with +-window drift and strict anti-replay protection.

    Returns the matched integer time_step if valid and unused, else None.
    """
    cleaned = code.strip().replace(" ", "")
    if not TOTP_CODE_REGEX.fullmatch(cleaned) or not secret_b32:
        return None

    current_step = int((now_ts if now_ts is not None else time.time()) // 30)
    for delta in range(-window, window + 1):
        step = current_step + delta
        if step <= last_used_step:
            continue
        expected = compute_totp_code(secret_b32, step)
        if hmac.compare_digest(cleaned, expected):
            return step
    return None


def build_otpauth_uri(secret_b32: str, account_email: str, issuer: str = "FinTrack") -> str:
    """Build standard otpauth:// URI for authenticator apps."""
    label = quote(f"{issuer}:{account_email}")
    return (
        f"otpauth://totp/{label}?secret={quote(secret_b32)}"
        f"&issuer={quote(issuer)}&algorithm=SHA1&digits=6&period=30"
    )


def generate_recovery_codes(count: int = 6) -> list[str]:
    """Generate human-readable single-use backup recovery codes (XXXX-XXXX)."""
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    codes: list[str] = []
    for _ in range(count):
        part1 = "".join(secrets.choice(alphabet) for _ in range(4))
        part2 = "".join(secrets.choice(alphabet) for _ in range(4))
        codes.append(f"{part1}-{part2}")
    return codes


def sanitize_user_agent(raw_ua: str) -> str:
    """Strip control characters and bound User-Agent length for safe display."""
    cleaned = re.sub(r"[\x00-\x1f\x7f]", "", raw_ua or "").strip()
    return cleaned[:160] if cleaned else "Unknown Client"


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
