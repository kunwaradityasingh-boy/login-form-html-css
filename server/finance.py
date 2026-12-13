"""Validation, integer-minor-unit money conversion, and CSV sanitization helpers."""

from __future__ import annotations

import csv
import io
import re
from datetime import date
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP

TX_TYPES = ("income", "expense")
CATEGORIES = (
    "Food & Dining",
    "Rent & Bills",
    "Transport",
    "Shopping",
    "Health",
    "Entertainment",
    "Salary",
    "Freelance",
    "Other",
)
DATE_REGEX = re.compile(r"^\d{4}-\d{2}-\d{2}$")
MONTH_REGEX = re.compile(r"^\d{4}-\d{2}$")
MAX_AMOUNT_PAISE = 100_000_000 * 100  # 10 crore INR cap


def parse_amount_to_paise(raw_amount: object) -> int | None:
    """Convert decimal currency input (e.g. '499.50') into exact integer paise."""
    if raw_amount is None or isinstance(raw_amount, bool):
        return None
    try:
        dec = Decimal(str(raw_amount).strip())
    except (InvalidOperation, ValueError):
        return None

    if not dec.is_finite() or dec <= 0:
        return None

    paise = int((dec * 100).quantize(Decimal("1"), rounding=ROUND_HALF_UP))
    if paise <= 0 or paise > MAX_AMOUNT_PAISE:
        return None
    return paise


def parse_budget_to_paise(raw_amount: object) -> int | None:
    """Convert monthly budget input (>= 0) into exact integer paise."""
    if raw_amount is None or isinstance(raw_amount, bool):
        return None
    try:
        dec = Decimal(str(raw_amount).strip())
    except (InvalidOperation, ValueError):
        return None

    if not dec.is_finite() or dec < 0:
        return None

    paise = int((dec * 100).quantize(Decimal("1"), rounding=ROUND_HALF_UP))
    if paise > MAX_AMOUNT_PAISE:
        return None
    return paise


def validate_tx_date(raw_date: str) -> str | None:
    """Validate YYYY-MM-DD calendar date and return normalized string or None."""
    value = raw_date.strip()
    if not DATE_REGEX.fullmatch(value):
        return None
    try:
        date.fromisoformat(value)
    except ValueError:
        return None
    return value


def validate_month(raw_month: str) -> str | None:
    """Validate YYYY-MM month string and return normalized string or None."""
    value = raw_month.strip()
    if not MONTH_REGEX.fullmatch(value):
        return None
    try:
        date.fromisoformat(f"{value}-01")
    except ValueError:
        return None
    return value


def sanitize_csv_cell(value: object) -> str:
    """Prevent CSV formula injection in spreadsheet apps (Excel/Sheets)."""
    text = str(value)
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return f"'{text}"
    return text


def build_transactions_csv(rows: list[dict[str, object]]) -> str:
    """Serialize transaction rows to RFC-4180 CSV with formula-injection protection."""
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(["ID", "Date", "Type", "Category", "Description", "Amount (INR)"])
    for row in rows:
        amount_inr = f"{int(row['amount_paise']) / 100:.2f}"
        writer.writerow(
            [
                row["id"],
                sanitize_csv_cell(row["tx_date"]),
                sanitize_csv_cell(row["tx_type"]),
                sanitize_csv_cell(row["category"]),
                sanitize_csv_cell(row["description"]),
                amount_inr,
            ]
        )
    return buf.getvalue()
