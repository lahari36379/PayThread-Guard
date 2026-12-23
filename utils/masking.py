"""Sensitive data masking utilities for PayThread Guard.

All UI views, reports, exports, and audit logs must use these helpers so full
bank account numbers and secrets are never exposed in normal views.
"""

from __future__ import annotations

import re
from typing import Optional


def normalize_account_number(raw: Optional[str]) -> str:
    """Strip spaces, hyphens, and underscores while preserving leading zeros."""
    if not raw:
        return ""
    cleaned = re.sub(r"[\s\-_]+", "", str(raw).strip())
    return cleaned


def is_masked_account(raw: Optional[str]) -> bool:
    """Return True if the supplied account string is already masked (e.g., XXXX1234 or ****1234)."""
    if not raw:
        return False
    compact = normalize_account_number(raw)
    return bool(re.search(r"[xX*•#]", compact))


def extract_last_four(raw: Optional[str]) -> str:
    """Extract trailing 4 alphanumeric characters from an account number."""
    compact = normalize_account_number(raw)
    if not compact:
        return ""
    if len(compact) <= 4:
        return compact
    return compact[-4:]


def mask_account_number(raw: Optional[str], visible_digits: int = 4) -> str:
    """Mask an account number showing only the last N digits (e.g., XXXXXXXX1234)."""
    compact = normalize_account_number(raw)
    if not compact:
        return "Not Provided"
    if len(compact) <= visible_digits:
        return "X" * max(4, 8 - len(compact)) + compact
    # If already masked with X/*, normalize mask char to X
    if is_masked_account(compact):
        last = compact[-visible_digits:]
        prefix_len = max(4, len(compact) - visible_digits)
        return ("X" * prefix_len) + last
    return ("X" * (len(compact) - visible_digits)) + compact[-visible_digits:]


def mask_account_from_last_four(last_four: Optional[str], total_length: int = 12) -> str:
    """Render a masked representation from stored last-four digits."""
    if not last_four:
        return "Not Provided"
    lf = str(last_four).strip()[-4:]
    pad = max(4, total_length - len(lf))
    return ("X" * pad) + lf


def mask_account_numbers_in_text(text: Optional[str]) -> str:
    """Scrub likely bank account numbers embedded in free-text evidence snippets."""
    if not text:
        return ""
    # Replace digits following account-like keywords
    pattern = re.compile(
        r"((?:account\s*(?:no\.?|number|#)?|a/c\s*(?:no\.?|number)?|acct\s*(?:no\.?|#)?|bank\s*account)\s*[:\-]?\s*)"
        r"([0-9xX*][0-9xX*\s\-]{4,24}[0-9])",
        re.IGNORECASE,
    )

    def _replace(match: re.Match[str]) -> str:
        label = match.group(1)
        acct = match.group(2)
        return f"{label}{mask_account_number(acct)}"

    masked = pattern.sub(_replace, text)
    # Also mask standalone long digit sequences (9-18 digits) that could be account numbers
    standalone = re.compile(r"(?<!\d)(\d{9,18})(?!\d)")
    masked = standalone.sub(lambda m: mask_account_number(m.group(1)), masked)
    return masked


def mask_email(email: Optional[str]) -> str:
    """Partially mask an email local part for privacy-sensitive logs."""
    if not email or "@" not in email:
        return email or ""
    local, domain = email.split("@", 1)
    if len(local) <= 2:
        masked_local = local[0] + "***"
    else:
        masked_local = local[:2] + "***"
    return f"{masked_local}@{domain}"


def sanitize_csv_cell(value: object) -> str:
    """Protect CSV exports against spreadsheet formula injection (CWE-1236)."""
    if value is None:
        return ""
    text = str(value)
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text
