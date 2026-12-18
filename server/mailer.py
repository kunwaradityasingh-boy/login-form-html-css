"""Optional SMTP email delivery using Python stdlib (zero external packages)."""

from __future__ import annotations

import smtplib
import threading
from email.message import EmailMessage

from . import config


def is_smtp_configured() -> bool:
    """Return True when SMTP credentials are configured in the environment."""
    return bool(config.SMTP_HOST and config.SMTP_USER and config.SMTP_PASS)


def send_email_sync(to_email: str, subject: str, text_body: str) -> bool:
    """Send a plain-text email synchronously over TLS/STARTTLS."""
    if not is_smtp_configured():
        return False

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = config.SMTP_FROM or config.SMTP_USER
    msg["To"] = to_email
    msg.set_content(text_body)

    if config.SMTP_PORT == 465:
        with smtplib.SMTP_SSL(config.SMTP_HOST, config.SMTP_PORT, timeout=10) as smtp:
            smtp.login(config.SMTP_USER, config.SMTP_PASS)
            smtp.send_message(msg)
    else:
        with smtplib.SMTP(config.SMTP_HOST, config.SMTP_PORT, timeout=10) as smtp:
            smtp.starttls()
            smtp.login(config.SMTP_USER, config.SMTP_PASS)
            smtp.send_message(msg)
    return True


def send_password_reset_email(to_email: str, reset_url: str, quiet: bool = False) -> bool:
    """Send password reset email if SMTP is configured, else log link in local dev."""
    if not is_smtp_configured():
        if not quiet:
            print(f"\n[DEV RESET LINK] {reset_url}\n")
        return False

    body = (
        "Hello,\n\n"
        "You requested a password reset for your Workspace OS account.\n"
        f"Open this one-time link (valid for 15 minutes):\n{reset_url}\n\n"
        "If you did not request this, you can safely ignore this email.\n"
    )

    def _worker() -> None:
        try:
            send_email_sync(to_email, "Workspace OS — Password Reset Link", body)
        except Exception as exc:
            if not quiet:
                print(f"[SMTP WARNING] Failed to send reset email: {exc}")

    threading.Thread(target=_worker, daemon=True).start()
    return True


def send_setup_otp_email(to_email: str, code: str, quiet: bool = False) -> bool:
    """Send 6-digit 2FA setup verification code via configured SMTP."""
    if not is_smtp_configured():
        return False

    body = (
        "Hello,\n\n"
        "Your 6-digit Workspace OS verification code for Two-Factor Authentication setup is:\n\n"
        f"    {code}\n\n"
        "This time-based code changes every 30 seconds.\n"
        "If you did not request this setup, ignore this email.\n"
    )

    def _worker() -> None:
        try:
            send_email_sync(to_email, "Workspace OS — 6-Digit 2FA Setup Code", body)
        except Exception as exc:
            if not quiet:
                print(f"[SMTP WARNING] Failed to send 2FA OTP email: {exc}")

    threading.Thread(target=_worker, daemon=True).start()
    return True


def send_verification_email(to_email: str, verify_url: str, quiet: bool = False) -> bool:
    """Send account email-verification link if SMTP configured, else log locally."""
    if not is_smtp_configured():
        if not quiet:
            print(f"\n[DEV VERIFY LINK] {verify_url}\n")
        return False

    body = (
        "Welcome to Workspace OS,\n\n"
        "Verify your email address by opening this link (valid for 24 hours):\n"
        f"{verify_url}\n\n"
        "If you did not create this account, you can ignore this email.\n"
    )

    def _worker() -> None:
        try:
            send_email_sync(to_email, "Workspace OS — Verify Your Email Address", body)
        except Exception as exc:
            if not quiet:
                print(f"[SMTP WARNING] Failed to send verification email: {exc}")

    threading.Thread(target=_worker, daemon=True).start()
    return True
