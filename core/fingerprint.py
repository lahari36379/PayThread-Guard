"""Payment Fingerprint engine — core innovation of PayThread Guard.

A Payment Fingerprint is a structured, versioned cryptographic representation
of an independently verified vendor's payment identity (NOT a biometric).
Uses normalized values + keyed HMAC-SHA256 digests with a secret stored outside
source code so raw account numbers are never compared directly in normal views.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional

from rapidfuzz import fuzz

from utils.masking import (
    extract_last_four,
    mask_account_from_last_four,
    mask_account_number,
    normalize_account_number,
)
from utils.security import compute_hmac_sha256, constant_time_compare, encrypt_text
from utils.validators import normalize_domain, normalize_ifsc


@dataclass
class FingerprintComparisonRow:
    field_name: str
    verified_value: str
    previous_email_value: str
    latest_email_value: str
    status: str  # Match | Mismatch | Missing | Uncertain


@dataclass
class FingerprintComparisonResult:
    has_verified_vendor: bool
    account_mismatch: bool = False
    account_uncertain: bool = False
    account_missing: bool = False
    ifsc_mismatch: bool = False
    ifsc_missing: bool = False
    beneficiary_mismatch: bool = False
    domain_mismatch: bool = False
    rows: List[FingerprintComparisonRow] = field(default_factory=list)
    evidence: Dict[str, str] = field(default_factory=dict)


def normalize_beneficiary(name: Optional[str]) -> str:
    """Normalize beneficiary names for consistent comparison."""
    if not name:
        return ""
    cleaned = " ".join(name.lower().strip().split())
    for suffix in (" pvt ltd", " pvt. ltd.", " private limited", " llp", " ltd", " ltd.", " corp", " inc"):
        if cleaned.endswith(suffix):
            cleaned = cleaned[: -len(suffix)].strip()
    return cleaned


def compute_account_hmac(raw_account: str) -> str:
    """Compute keyed HMAC-SHA256 of a normalized bank account number."""
    norm = normalize_account_number(raw_account)
    return compute_hmac_sha256(f"acct:{norm}")


def compute_payment_fingerprint_hash(
    vendor_name: str,
    verified_domain: str,
    beneficiary_name: str,
    account_hmac: str,
    ifsc_code: str,
) -> str:
    """Create a structured keyed HMAC-SHA256 Payment Fingerprint digest."""
    payload = "|".join(
        [
            vendor_name.strip().lower(),
            normalize_domain(verified_domain),
            normalize_beneficiary(beneficiary_name),
            account_hmac,
            normalize_ifsc(ifsc_code),
        ]
    )
    return compute_hmac_sha256(f"ptg_fp_v1:{payload}")


def prepare_fingerprint_record(
    vendor_name: str,
    verified_domain: str,
    beneficiary_name: str,
    raw_account_number: str,
    ifsc_code: str,
) -> Dict[str, str]:
    """Return encrypted account, HMAC, last-4, normalized IFSC, and fingerprint hash."""
    norm_acct = normalize_account_number(raw_account_number)
    norm_ifsc = normalize_ifsc(ifsc_code)
    acct_hmac = compute_account_hmac(norm_acct)
    fp_hash = compute_payment_fingerprint_hash(
        vendor_name=vendor_name,
        verified_domain=verified_domain,
        beneficiary_name=beneficiary_name,
        account_hmac=acct_hmac,
        ifsc_code=norm_ifsc,
    )
    return {
        "encrypted_account_number": encrypt_text(norm_acct),
        "account_hmac": acct_hmac,
        "account_last_four": extract_last_four(norm_acct),
        "ifsc_code": norm_ifsc,
        "fingerprint_hash": fp_hash,
    }


def _beneficiaries_match(extracted: str, verified: str) -> bool:
    e = normalize_beneficiary(extracted)
    v = normalize_beneficiary(verified)
    if not e or not v:
        return True
    if e == v:
        return True
    return fuzz.token_set_ratio(e, v) >= 82


def compare_against_fingerprint(
    verified_fp: Optional[Dict[str, object]],
    sender_domain: str,
    domain_mismatch: bool,
    previous_details: Optional[Dict[str, Optional[str]]],
    latest_details: Dict[str, object],
) -> FingerprintComparisonResult:
    """Compare extracted payment instructions against the active verified Payment Fingerprint."""
    prev = previous_details or {}
    latest_acct_raw = latest_details.get("bank_account_number") or ""
    latest_acct_masked = bool(latest_details.get("is_account_masked"))
    latest_acct_display = str(latest_details.get("masked_account") or "Not Provided")
    latest_ifsc = normalize_ifsc(str(latest_details.get("ifsc_code") or ""))
    latest_bene = str(latest_details.get("beneficiary_name") or "").strip()

    prev_acct_display = prev.get("masked_account") or "—"
    prev_ifsc = prev.get("ifsc_code") or "—"
    prev_bene = prev.get("beneficiary_name") or "—"
    prev_domain = prev.get("sender_domain") or "—"

    if not verified_fp:
        rows = [
            FingerprintComparisonRow("Sender Domain", "Unverified Vendor", prev_domain, sender_domain or "Missing", "Uncertain"),
            FingerprintComparisonRow("Beneficiary Name", "Unverified Vendor", prev_bene, latest_bene or "Not Provided", "Uncertain"),
            FingerprintComparisonRow("Bank Account Number", "Unverified Vendor", prev_acct_display, latest_acct_display, "Uncertain"),
            FingerprintComparisonRow("IFSC Code", "Unverified Vendor", prev_ifsc, latest_ifsc or "Not Provided", "Uncertain"),
        ]
        return FingerprintComparisonResult(
            has_verified_vendor=False,
            account_missing=not bool(latest_acct_raw),
            ifsc_missing=not bool(latest_ifsc),
            rows=rows,
        )

    v_domain = str(verified_fp.get("verified_domain") or "")
    v_bene = str(verified_fp.get("beneficiary_name") or "")
    v_acct_hmac = str(verified_fp.get("account_hmac") or "")
    v_acct_last4 = str(verified_fp.get("account_last_four") or "")
    v_acct_display = mask_account_from_last_four(v_acct_last4)
    v_ifsc = normalize_ifsc(str(verified_fp.get("ifsc_code") or ""))

    res = FingerprintComparisonResult(has_verified_vendor=True)

    # 1. Sender domain
    if not sender_domain:
        dom_status = "Missing"
    elif domain_mismatch:
        res.domain_mismatch = True
        dom_status = "Mismatch"
    else:
        dom_status = "Match"
    res.rows.append(
        FingerprintComparisonRow("Sender Domain", v_domain or "Not Set", prev_domain, sender_domain or "Not Provided", dom_status)
    )

    # 2. Beneficiary name
    if not latest_bene:
        bene_status = "Missing"
    elif _beneficiaries_match(latest_bene, v_bene):
        bene_status = "Match"
    else:
        res.beneficiary_mismatch = True
        bene_status = "Mismatch"
        res.evidence["beneficiary"] = f"Verified beneficiary: {v_bene} | Requested beneficiary: {latest_bene}"
    res.rows.append(
        FingerprintComparisonRow("Beneficiary Name", v_bene or "Not Set", prev_bene, latest_bene or "Not Provided", bene_status)
    )

    # 3. Bank account number (HMAC-SHA256 constant-time comparison; never trust last-4 alone!)
    if not latest_acct_raw:
        res.account_missing = True
        acct_status = "Missing"
    elif latest_acct_masked:
        # Masked account cannot prove identity even if last 4 digits match!
        res.account_uncertain = True
        acct_status = "Uncertain"
        res.evidence["account"] = (
            f"Latest message contains only a masked account ({latest_acct_display}); "
            "cannot confirm equality against full verified Payment Fingerprint."
        )
    else:
        latest_hmac = compute_account_hmac(str(latest_acct_raw))
        if constant_time_compare(latest_hmac, v_acct_hmac):
            acct_status = "Match"
        else:
            res.account_mismatch = True
            acct_status = "Mismatch"
            req_masked = mask_account_number(str(latest_acct_raw))
            res.evidence["account"] = (
                f"Verified account: {v_acct_display}. Requested account: {req_masked}."
            )
    res.rows.append(
        FingerprintComparisonRow("Bank Account Number", v_acct_display, prev_acct_display, latest_acct_display, acct_status)
    )

    # 4. IFSC code
    if not latest_ifsc:
        res.ifsc_missing = True
        ifsc_status = "Missing"
    elif constant_time_compare(latest_ifsc, v_ifsc):
        ifsc_status = "Match"
    else:
        res.ifsc_mismatch = True
        ifsc_status = "Mismatch"
        res.evidence["ifsc"] = f"Verified IFSC: {v_ifsc}. Requested IFSC: {latest_ifsc}."
    res.rows.append(
        FingerprintComparisonRow("IFSC Code", v_ifsc or "Not Set", prev_ifsc, latest_ifsc or "Not Provided", ifsc_status)
    )

    return res
