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
MAX_CSV_IMPORT_ROWS = 200
MAX_CSV_CHARS = 64 * 1024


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


def _strip_csv_formula_guard(value: str) -> str:
    text = value.strip()
    if len(text) >= 2 and text[0] == "'" and text[1] in ("=", "+", "-", "@"):
        return text[1:]
    return text


def parse_transactions_csv(raw_csv: str) -> tuple[list[dict[str, object]], str | None]:
    """Parse and validate bulk CSV transactions.

    Accepted columns (header optional if 5 cols):
    Date (YYYY-MM-DD), Type (income/expense), Category, Description, Amount
    Also accepts FinTrack's own 6-column export format (ID, Date, Type, Category, Description, Amount).
    """
    if not raw_csv or not raw_csv.strip():
        return [], "CSV content is empty."
    if len(raw_csv) > MAX_CSV_CHARS:
        return [], "CSV file exceeds 64 KB size limit."

    reader = csv.reader(io.StringIO(raw_csv.strip()))
    parsed_items: list[dict[str, object]] = []

    for row_num, cols in enumerate(reader, start=1):
        if not any(cell.strip() for cell in cols):
            continue

        # Skip header row if detected
        first_lower = cols[0].strip().lower()
        if row_num == 1 and first_lower in ("id", "date", "tx_date"):
            continue

        if len(parsed_items) >= MAX_CSV_IMPORT_ROWS:
            return [], f"Import limited to {MAX_CSV_IMPORT_ROWS} rows per upload."

        if len(cols) == 6:
            _, raw_date, raw_type, raw_cat, raw_desc, raw_amt = cols
        elif len(cols) == 5:
            raw_date, raw_type, raw_cat, raw_desc, raw_amt = cols
        else:
            return [], f"Row {row_num}: expected 5 or 6 columns."

        tx_date = validate_tx_date(_strip_csv_formula_guard(raw_date))
        tx_type = _strip_csv_formula_guard(raw_type).lower()
        category = _strip_csv_formula_guard(raw_cat)
        description = _strip_csv_formula_guard(raw_desc)[:120]
        amount_paise = parse_amount_to_paise(raw_amt)

        if tx_date is None:
            return [], f"Row {row_num}: invalid date '{raw_date.strip()}' (use YYYY-MM-DD)."
        if tx_type not in TX_TYPES:
            return [], f"Row {row_num}: invalid type '{raw_type.strip()}' (income/expense)."
        if category not in CATEGORIES:
            return [], f"Row {row_num}: unknown category '{category}'."
        if not description:
            return [], f"Row {row_num}: description is required."
        if amount_paise is None:
            return [], f"Row {row_num}: invalid positive amount '{raw_amt.strip()}'."

        parsed_items.append(
            {
                "tx_type": tx_type,
                "amount_paise": amount_paise,
                "category": category,
                "description": description,
                "tx_date": tx_date,
            }
        )

    if not parsed_items:
        return [], "No valid transaction rows found in CSV."
    return parsed_items, None
