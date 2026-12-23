"""Validation and safe sanitization utilities for PayThread Guard."""

from __future__ import annotations

import html
import re
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Optional, Tuple

from utils.masking import normalize_account_number

IFSC_PATTERN = re.compile(r"^[A-Z]{4}0[A-Z0-9]{6}$")
EMAIL_PATTERN = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")
DOMAIN_PATTERN = re.compile(r"^[a-z0-9.\-]+\.[a-z]{2,}$")
ALLOWED_UPLOAD_EXTENSIONS = {".txt", ".eml"}
DEFAULT_MAX_UPLOAD_MB = 5


def is_valid_ifsc(code: Optional[str]) -> bool:
    """Validate Indian Financial System Code (4 letters, '0', 6 alphanumeric chars)."""
    if not code:
        return False
    return bool(IFSC_PATTERN.match(str(code).strip().upper()))


def normalize_ifsc(code: Optional[str]) -> str:
    """Normalize IFSC code to stripped uppercase."""
    if not code:
        return ""
    return re.sub(r"[\s\-]+", "", str(code).strip().upper())


def is_valid_email(email: Optional[str]) -> bool:
    """Basic structural validation for email addresses."""
    if not email:
        return False
    return bool(EMAIL_PATTERN.match(str(email).strip()))


def normalize_domain(domain_or_email: Optional[str]) -> str:
    """Extract and normalize domain safely including basic IDNA handling."""
    if not domain_or_email:
        return ""
    val = str(domain_or_email).strip().lower()
    if "@" in val:
        val = val.split("@", 1)[1]
    val = val.strip().strip("<>()[].,;\"'")
    # Convert internationalized domain names safely to ASCII punycode
    try:
        val = val.encode("idna").decode("ascii").lower()
    except Exception:
        val = val.lower()
    return val


def is_valid_account_number(account: Optional[str]) -> bool:
    """Validate normalized bank account number format (6-20 alphanumeric digits)."""
    compact = normalize_account_number(account)
    if not compact:
        return False
    return bool(re.match(r"^[0-9]{6,20}$", compact))


def validate_uploaded_file(
    filename: str,
    size_bytes: int,
    max_mb: int = DEFAULT_MAX_UPLOAD_MB,
) -> Tuple[bool, str]:
    """Validate uploaded email file extension and size."""
    if not filename:
        return False, "Missing filename."
    ext = Path(filename).suffix.lower()
    if ext not in ALLOWED_UPLOAD_EXTENSIONS:
        return (
            False,
            f"Unsupported file type '{ext or 'none'}'. Only .txt and .eml files are allowed.",
        )
    max_bytes = max_mb * 1024 * 1024
    if size_bytes <= 0:
        return False, f"File '{filename}' is empty."
    if size_bytes > max_bytes:
        return (
            False,
            f"File '{filename}' exceeds the {max_mb} MB size limit ({size_bytes / (1024 * 1024):.2f} MB).",
        )
    return True, "OK"


def escape_html(text: Optional[str]) -> str:
    """Safely escape untrusted text for HTML display (prevents XSS)."""
    if text is None:
        return ""
    return html.escape(str(text), quote=True)


def sanitize_filename(name: Optional[str]) -> str:
    """Remove path traversal and unsafe characters from a filename."""
    if not name:
        return "file"
    base = Path(str(name)).name
    cleaned = re.sub(r"[^A-Za-z0-9._\-]", "_", base)
    return cleaned or "file"


def amount_to_minor_units(amount_str: str | Decimal | int) -> Optional[int]:
    """Convert monetary amount to integer minor units (e.g., paise/cents) using Decimal."""
    if amount_str is None:
        return None
    try:
        if isinstance(amount_str, int):
            return amount_str * 100
        cleaned = str(amount_str).replace(",", "").strip()
        if not cleaned:
            return None
        dec = Decimal(cleaned)
        if dec < 0:
            return None
        return int((dec * Decimal("100")).quantize(Decimal("1")))
    except (InvalidOperation, ValueError):
        return None


def format_minor_units(minor_units: Optional[int], currency: str = "INR") -> str:
    """Format integer minor units nicely without floating-point inaccuracy."""
    if minor_units is None:
        return "Not Specified"
    dec = Decimal(minor_units) / Decimal("100")
    whole = int(dec)
    frac = int((dec - whole) * Decimal("100"))
    cur = (currency or "INR").upper()
    if cur == "INR":
        formatted_whole = _format_indian_number(whole)
        if frac:
            return f"₹{formatted_whole}.{frac:02d}"
        return f"₹{formatted_whole}"
    symbol = {"$": "$", "USD": "$", "EUR": "€", "GBP": "£"}.get(cur, f"{cur} ")
    if frac:
        return f"{symbol}{whole:,}.{frac:02d}"
    return f"{symbol}{whole:,}"


def _format_indian_number(num: int) -> str:
    """Format integer using Indian numbering system (e.g., 2,00,000)."""
    s = str(abs(num))
    if len(s) <= 3:
        res = s
    else:
        last3 = s[-3:]
        rest = s[:-3]
        groups = []
        while len(rest) > 2:
            groups.insert(0, rest[-2:])
            rest = rest[:-2]
        if rest:
            groups.insert(0, rest)
        res = ",".join(groups) + "," + last3
    return f"-{res}" if num < 0 else res


def validate_password_strength(password: str) -> Tuple[bool, str]:
    """Ensure user-chosen passwords meet basic security guidelines."""
    if not password or len(password) < 8:
        return False, "Password must be at least 8 characters long."
    if not re.search(r"[A-Za-z]", password):
        return False, "Password must contain at least one letter."
    if not re.search(r"[0-9]", password):
        return False, "Password must contain at least one digit."
    return True, "OK"
