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
from pathlib import Path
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


class TotpSecretCipher:
    """Authenticated encryption-at-rest for TOTP seeds with key rotation support.

    Uses Python stdlib HKDF-SHA256 key derivation + SHA-256 CTR stream cipher +
    HMAC-SHA256 (Encrypt-then-MAC). Stored format: v1:<kid>:<nonce>:<ct>:<tag>.
    """

    PREFIX = "v1:"

    def __init__(self, keyring: dict[str, bytes], primary_kid: str | None = None) -> None:
        self._keyring = dict(keyring)
        self.primary_kid = primary_kid or (next(iter(self._keyring)) if self._keyring else "")

    @property
    def is_configured(self) -> bool:
        return bool(self._keyring and self.primary_kid in self._keyring)

    @classmethod
    def from_raw_keys(cls, raw_keys: str) -> "TotpSecretCipher":
        keyring: dict[str, bytes] = {}
        primary_kid: str | None = None
        cleaned = (raw_keys or "").strip()
        if not cleaned:
            return cls(keyring, None)

        entries = [part.strip() for part in cleaned.split(",") if part.strip()]
        for idx, entry in enumerate(entries, start=1):
            if ":" in entry:
                kid, secret_val = entry.split(":", 1)
                kid = re.sub(r"[^a-zA-Z0-9_-]", "", kid.strip()) or f"k{idx}"
                secret_val = secret_val.strip()
            else:
                kid = f"k{idx}"
                secret_val = entry
            if not secret_val:
                continue
            master = hashlib.sha256(secret_val.encode("utf-8")).digest()
            keyring[kid] = master
            if primary_kid is None:
                primary_kid = kid
        return cls(keyring, primary_kid)

    @classmethod
    def from_env_or_dev(
        cls,
        db_path: Path,
        explicit_keys: str | None = None,
        is_production: bool = False,
    ) -> "TotpSecretCipher":
        if explicit_keys is not None:
            return cls.from_raw_keys(explicit_keys)

        from . import config

        env_keys = config.TOTP_ENCRYPTION_KEYS or config.TOTP_ENCRYPTION_KEY
        if env_keys:
            return cls.from_raw_keys(env_keys)

        if is_production:
            return cls({}, None)

        dev_key_file = db_path.parent / ".totp_dev.key"
        db_path.parent.mkdir(parents=True, exist_ok=True)
        if dev_key_file.is_file():
            key_text = dev_key_file.read_text(encoding="utf-8").strip()
        else:
            key_text = secrets.token_urlsafe(32)
            dev_key_file.write_text(key_text, encoding="utf-8")
            try:
                dev_key_file.chmod(0o600)
            except OSError:
                pass
        return cls.from_raw_keys(f"dev1:{key_text}")

    @staticmethod
    def _derive_subkeys(master: bytes, nonce: bytes) -> tuple[bytes, bytes]:
        enc_key = hmac.new(master, b"enc|" + nonce, hashlib.sha256).digest()
        mac_key = hmac.new(master, b"mac|" + nonce, hashlib.sha256).digest()
        return enc_key, mac_key

    @staticmethod
    def _keystream(enc_key: bytes, nonce: bytes, length: int) -> bytes:
        out = bytearray()
        counter = 0
        while len(out) < length:
            block = hmac.new(
                enc_key, nonce + struct.pack(">I", counter), hashlib.sha256
            ).digest()
            out.extend(block)
            counter += 1
        return bytes(out[:length])

    @classmethod
    def is_encrypted(cls, stored: str) -> bool:
        return bool(stored and stored.startswith(cls.PREFIX))

    def encrypt(self, plaintext_b32: str) -> str:
        if not plaintext_b32:
            return ""
        if not self.is_configured:
            raise RuntimeError("TOTP encryption key is not configured.")
        master = self._keyring[self.primary_kid]
        nonce = secrets.token_bytes(16)
        enc_key, mac_key = self._derive_subkeys(master, nonce)
        plain_bytes = plaintext_b32.strip().upper().encode("utf-8")
        stream = self._keystream(enc_key, nonce, len(plain_bytes))
        ct = bytes(a ^ b for a, b in zip(plain_bytes, stream))
        aad = f"{self.PREFIX}{self.primary_kid}".encode("utf-8")
        tag = hmac.new(mac_key, aad + b"|" + nonce + ct, hashlib.sha256).digest()
        return ":".join(
            [
                "v1",
                self.primary_kid,
                base64.urlsafe_b64encode(nonce).decode("ascii").rstrip("="),
                base64.urlsafe_b64encode(ct).decode("ascii").rstrip("="),
                base64.urlsafe_b64encode(tag).decode("ascii").rstrip("="),
            ]
        )

    @staticmethod
    def _b64d(value: str) -> bytes:
        padded = value + "=" * ((4 - len(value) % 4) % 4)
        return base64.urlsafe_b64decode(padded.encode("ascii"))

    def decrypt(self, stored: str) -> tuple[str, bool]:
        """Return (plaintext_b32, needs_reencrypt)."""
        cleaned = (stored or "").strip()
        if not cleaned:
            return "", False

        if not cleaned.startswith(self.PREFIX):
            # Legacy unencrypted Base32 secret from v1/v2 pre-migration rows
            if re.fullmatch(r"[A-Z2-7]{16,64}", cleaned.upper()):
                return cleaned.upper(), True
            raise ValueError("Unrecognized TOTP secret format.")

        if not self.is_configured:
            raise RuntimeError("TOTP encryption key is not configured.")

        parts = cleaned.split(":")
        if len(parts) != 5:
            raise ValueError("Malformed encrypted TOTP secret.")
        _, kid, nonce_b64, ct_b64, tag_b64 = parts
        master = self._keyring.get(kid)
        if master is None:
            raise ValueError(f"Unknown TOTP encryption key id '{kid}'.")

        nonce = self._b64d(nonce_b64)
        ct = self._b64d(ct_b64)
        tag = self._b64d(tag_b64)
        enc_key, mac_key = self._derive_subkeys(master, nonce)
        aad = f"{self.PREFIX}{kid}".encode("utf-8")
        expected_tag = hmac.new(mac_key, aad + b"|" + nonce + ct, hashlib.sha256).digest()
        if not hmac.compare_digest(tag, expected_tag):
            raise ValueError("TOTP secret integrity check failed.")

        stream = self._keystream(enc_key, nonce, len(ct))
        plain = bytes(a ^ b for a, b in zip(ct, stream)).decode("utf-8")
        return plain, (kid != self.primary_kid)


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
