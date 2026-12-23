"""Regex and context-aware payment information extraction engine.

Extracts beneficiary name, bank account number(s), IFSC code, bank name,
invoice number, payment amount (in integer minor units using Decimal), currency,
due date, and payment instructions while preserving leading zeros and avoiding
confusion with phone numbers or invoice numbers.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import List, Optional

from utils.masking import (
    extract_last_four,
    is_masked_account,
    mask_account_number,
    normalize_account_number,
)
from utils.validators import amount_to_minor_units, is_valid_ifsc, normalize_ifsc

# Context-anchored bank account patterns (avoids matching phone/invoice numbers)
_ACCOUNT_LABEL_RE = re.compile(
    r"(?:bank\s+account(?:\s+(?:no\.?|number|#))?|"
    r"account\s*(?:no\.?|number|#)|"
    r"a/c\s*(?:no\.?|number)?|"
    r"acct\.?\s*(?:no\.?|number|#)?|"
    r"new\s+account(?:\s+(?:no\.?|number))?|"
    r"updated\s+account(?:\s+(?:no\.?|number))?|"
    r"to\s+account)"
    r"\s*[:\-]?\s*"
    r"([xX*•#0-9][xX*•#0-9\s\-]{4,24}[0-9A-Za-z])",
    re.IGNORECASE,
)

# Standalone IFSC pattern (4 letters, '0', 6 alphanumeric) optionally labeled
_IFSC_LABELED_RE = re.compile(
    r"(?:IFSC(?:\s+code)?|IFSC/RTGS(?:\s+code)?)\s*[:\-]?\s*([A-Z0-9\s\-]{8,15})",
    re.IGNORECASE,
)
_IFSC_RAW_RE = re.compile(r"\b([A-Z]{4}0[A-Z0-9]{6})\b")

_BENEFICIARY_RE = re.compile(
    r"(?:beneficiary(?:\s+name)?|account\s+(?:holder|name)|payee(?:\s+name)?|favor\s+of|favour\s+of)"
    r"\s*[:\-]\s*([^\n\r,;|]{2,90})",
    re.IGNORECASE,
)

_BANK_NAME_RE = re.compile(
    r"(?:bank(?:\s+name)?)\s*[:\-]\s*([^\n\r,;|]{3,70})",
    re.IGNORECASE,
)

_INVOICE_RE = re.compile(
    r"\b(?:invoice(?:\s*(?:no\.?|number|#))?|inv|bill(?:\s*(?:no\.?|number|#))?|statement)\s*[:\-#]?\s*([A-Z]{0,5}[\-/]?[0-9]{2,4}[A-Z0-9\-/]*)",
    re.IGNORECASE,
)

_DUE_DATE_RE = re.compile(
    r"(?:due\s+date|payable\s+by|payment\s+due)\s*[:\-]\s*([0-9]{1,2}\s+[A-Za-z]{3,9}\s+[0-9]{4}|[0-9]{4}-[0-9]{2}-[0-9]{2}|[0-9]{2}/[0-9]{2}/[0-9]{4})",
    re.IGNORECASE,
)

# Monetary amounts supporting Indian & international formats
_AMOUNT_PATTERNS = [
    # Currency prefix: ₹2,00,000 | INR 2,00,000 | Rs. 2,00,000 | USD 5,000.00
    re.compile(
        r"(₹|INR|Rs\.?|USD|\$|EUR|€|GBP|£)\s*([0-9]{1,3}(?:,[0-9]{2,3})+(?:\.[0-9]{1,2})?|[0-9]+(?:\.[0-9]{1,2})?)",
        re.IGNORECASE,
    ),
    # Currency suffix: 200,000 INR | 2,00,000.00 INR
    re.compile(
        r"([0-9]{1,3}(?:,[0-9]{2,3})+(?:\.[0-9]{1,2})?|[0-9]+(?:\.[0-9]{1,2})?)\s*(INR|USD|EUR|GBP)\b",
        re.IGNORECASE,
    ),
]

_CURRENCY_MAP = {
    "₹": "INR",
    "inr": "INR",
    "rs": "INR",
    "rs.": "INR",
    "$": "USD",
    "usd": "USD",
    "€": "EUR",
    "eur": "EUR",
    "£": "GBP",
    "gbp": "GBP",
}

_INSTRUCTION_SENTENCE_RE = re.compile(
    r"(?:please|kindly)?[^.\n]*(?:transfer|remit|wire|pay|process|update|direct|use)[^.\n]*(?:account|ifsc|beneficiary|payment|invoice)[^.\n]*",
    re.IGNORECASE,
)


@dataclass
class ExtractedPaymentDetails:
    """Normalized payment information extracted from an email message."""

    beneficiary_name: Optional[str] = None
    bank_account_number: Optional[str] = None  # Normalized internal value (never displayed raw!)
    account_last_four: Optional[str] = None
    masked_account: str = "Not Provided"
    is_account_masked: bool = False
    all_accounts_found: List[str] = field(default_factory=list)
    multiple_accounts_detected: bool = False
    ifsc_code: Optional[str] = None
    invalid_ifsc_candidate: Optional[str] = None
    bank_name: Optional[str] = None
    payment_amount_minor_units: Optional[int] = None
    currency: str = "INR"
    invoice_number: Optional[str] = None
    due_date: Optional[str] = None
    payment_instruction: Optional[str] = None
    extraction_status: str = "missing"  # complete | partial | missing | uncertain
    warnings: List[str] = field(default_factory=list)


def _clean_captured_account(candidate: str) -> Optional[str]:
    """Normalize account candidate while stripping trailing words or punctuation."""
    # Stop at the first non-account delimiter like newline, comma, or letters that aren't X/x
    token = re.split(r"[,.;\n\r]|(?:\s+(?:IFSC|Bank|and|or|to|for|from|in)\b)", candidate.strip(), maxsplit=1, flags=re.IGNORECASE)[0]
    compact = normalize_account_number(token)
    if not compact:
        return None
    # Reject obvious non-accounts (too short or too long)
    if len(compact) < 6 or len(compact) > 22:
        return None
    # Allow digits (and mask characters X/x/*)
    if not re.match(r"^[0-9xX*•#]+$", compact):
        return None
    # Reject purely masked with zero visible digits
    if not re.search(r"\d", compact):
        return None
    return compact


def _extract_amount(text: str) -> tuple[Optional[int], str]:
    for pat in _AMOUNT_PATTERNS:
        m = pat.search(text)
        if m:
            if pat is _AMOUNT_PATTERNS[0]:
                cur_raw, amt_raw = m.group(1), m.group(2)
            else:
                amt_raw, cur_raw = m.group(1), m.group(2)
            minor = amount_to_minor_units(amt_raw)
            cur = _CURRENCY_MAP.get(cur_raw.lower().strip(), "INR")
            if minor is not None and minor > 0:
                return minor, cur
    return None, "INR"


def extract_payment_details(active_body: str, subject: str = "") -> ExtractedPaymentDetails:
    """Extract normalized payment information from a message's active (non-quoted) body."""
    details = ExtractedPaymentDetails()
    combined = f"{subject}\n{active_body}".strip()
    if not combined:
        return details

    # 1. Bank account extraction (context-anchored only)
    found_accounts: List[str] = []
    for match in _ACCOUNT_LABEL_RE.finditer(active_body):
        raw_val = match.group(1)
        cleaned = _clean_captured_account(raw_val)
        if cleaned and cleaned not in found_accounts:
            found_accounts.append(cleaned)

    if found_accounts:
        details.all_accounts_found = found_accounts
        if len(found_accounts) > 1:
            details.multiple_accounts_detected = True
            details.warnings.append(
                f"Multiple bank account numbers ({len(found_accounts)}) detected in this message. "
                "Using the last referenced account for comparison — analyst review required."
            )
            # When comparing inside a single message mentioning old -> new, prefer last
            selected = found_accounts[-1]
        else:
            selected = found_accounts[0]

        details.bank_account_number = selected
        details.is_account_masked = is_masked_account(selected)
        details.account_last_four = extract_last_four(selected)
        details.masked_account = mask_account_number(selected)

    # 2. IFSC extraction and strict validation
    ifsc_raw_matches = _IFSC_RAW_RE.findall(active_body.upper())
    labeled_matches = _IFSC_LABELED_RE.findall(active_body)
    valid_ifsc: Optional[str] = None
    invalid_candidate: Optional[str] = None

    for cand in labeled_matches:
        token = re.split(r"[\s,;.\n]|(?:\b(?:BANK|ACCOUNT|A/C|BRANCH)\b)", cand.strip(), maxsplit=1, flags=re.IGNORECASE)[0]
        norm = normalize_ifsc(token)
        if is_valid_ifsc(norm):
            valid_ifsc = norm
            break
        elif norm and len(norm) >= 6:
            invalid_candidate = norm

    if not valid_ifsc and ifsc_raw_matches:
        for cand in ifsc_raw_matches:
            norm = normalize_ifsc(cand)
            if is_valid_ifsc(norm):
                valid_ifsc = norm
                break

    details.ifsc_code = valid_ifsc
    if not valid_ifsc and invalid_candidate:
        details.invalid_ifsc_candidate = invalid_candidate
        details.warnings.append(
            f"Candidate IFSC '{invalid_candidate}' does not match the valid 11-character format (AAAA0XXXXXX)."
        )

    # 3. Beneficiary name (avoid matching "Account Number" or "Bank")
    bm = _BENEFICIARY_RE.search(active_body)
    if bm:
        val = bm.group(1).strip().rstrip(".")
        if val and val.lower() not in {"account", "number", "ifsc", "details"}:
            details.beneficiary_name = val

    # 4. Bank name
    bn = _BANK_NAME_RE.search(active_body)
    if bn:
        val = bn.group(1).strip().rstrip(".")
        if val and not re.match(r"^(?:account|number|no\.?)\b", val, re.IGNORECASE):
            details.bank_name = val

    # 5. Invoice number (check subject and active body)
    inv_m = _INVOICE_RE.search(combined)
    if inv_m:
        inv_val = inv_m.group(1).strip().rstrip(".,;:")
        if len(inv_val) >= 3 and re.search(r"\d", inv_val):
            details.invoice_number = inv_val

    # 6. Payment amount & currency
    minor, currency = _extract_amount(combined)
    details.payment_amount_minor_units = minor
    details.currency = currency

    # 7. Due date
    dm = _DUE_DATE_RE.search(active_body)
    if dm:
        details.due_date = dm.group(1).strip()

    # 8. Representative payment instruction snippet
    im = _INSTRUCTION_SENTENCE_RE.search(active_body)
    if im:
        details.payment_instruction = im.group(0).strip()[:240]

    # 9. Determine extraction status
    has_acct = bool(details.bank_account_number)
    has_ifsc = bool(details.ifsc_code)
    has_amt = details.payment_amount_minor_units is not None

    if details.is_account_masked or details.multiple_accounts_detected or details.invalid_ifsc_candidate:
        details.extraction_status = "uncertain"
    elif has_acct and has_ifsc:
        details.extraction_status = "complete"
    elif has_acct or has_ifsc or has_amt or details.beneficiary_name or details.invoice_number:
        details.extraction_status = "partial"
    else:
        details.extraction_status = "missing"

    return details
