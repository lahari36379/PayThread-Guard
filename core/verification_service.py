"""Human-in-the-loop verification, vendor change control, and investigation service.

Enforces backend RBAC and separation of duties so changed bank details can NEVER
become the active Payment Fingerprint automatically from incoming email text.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, Optional

from core.authorization import require_permission
from core.fingerprint import compute_payment_fingerprint_hash, prepare_fingerprint_record
from database import repositories as repo
from utils.audit import log_event
from utils.masking import mask_account_from_last_four
from utils.validators import is_valid_account_number, is_valid_email, is_valid_ifsc, normalize_domain

VERIFICATION_STATUSES = (
    "Pending Review",
    "Verification Required",
    "Under Investigation",
    "Verified Legitimate",
    "Confirmed Fraud",
    "Rejected",
    "Approved for Normal Processing",
)

VERIFICATION_METHODS = (
    "Phone callback via previously trusted contact",
    "Video call with authorized vendor finance officer",
    "Signed bank verification letter / cancelled cheque",
    "In-person treasury confirmation",
    "Escalated to cybersecurity team",
)


def create_vendor(
    actor: Dict[str, Any],
    vendor_name: str,
    official_email: str,
    verified_domain: str,
    trusted_contact: str,
    beneficiary_name: str,
    bank_account_number: str,
    ifsc_code: str,
    bank_name: str,
    verification_status: str = "Verified",
    db_path: Optional[str | Path] = None,
) -> int:
    require_permission(actor, "manage_vendors")
    if not vendor_name.strip():
        raise ValueError("Vendor name is required.")
    if not is_valid_email(official_email):
        raise ValueError("Please enter a valid official vendor email address.")
    domain = normalize_domain(verified_domain or official_email)
    if not domain:
        raise ValueError("Verified email domain is required.")
    if not is_valid_account_number(bank_account_number):
        raise ValueError("Bank account number must contain 6–20 digits.")
    if not is_valid_ifsc(ifsc_code):
        raise ValueError("IFSC code must match format: 4 letters, '0', and 6 alphanumeric characters.")
    if repo.get_vendor_by_name(vendor_name, db_path=db_path):
        raise ValueError(f"Vendor '{vendor_name}' already exists.")

    fp_data = prepare_fingerprint_record(
        vendor_name=vendor_name,
        verified_domain=domain,
        beneficiary_name=beneficiary_name or vendor_name,
        raw_account_number=bank_account_number,
        ifsc_code=ifsc_code,
    )
    vid, fpid = repo.create_vendor_with_fingerprint(
        vendor_name=vendor_name,
        official_email=official_email,
        verified_domain=domain,
        trusted_contact=trusted_contact,
        verification_status=verification_status,
        beneficiary_name=beneficiary_name or vendor_name,
        encrypted_account_number=fp_data["encrypted_account_number"],
        account_hmac=fp_data["account_hmac"],
        account_last_four=fp_data["account_last_four"],
        ifsc_code=fp_data["ifsc_code"],
        bank_name=bank_name,
        fingerprint_hash=fp_data["fingerprint_hash"],
        verified_by=actor["user_id"],
        db_path=db_path,
    )
    log_event(
        "VENDOR_CREATED",
        "vendor",
        f"Created vendor '{vendor_name}' ({domain}) with Payment Fingerprint v1 ({mask_account_from_last_four(fp_data['account_last_four'])}).",
        user_id=actor["user_id"],
        resource_id=vid,
        db_path=db_path,
    )
    return vid


def update_vendor_metadata(
    actor: Dict[str, Any],
    vendor_id: int,
    official_email: str,
    verified_domain: str,
    trusted_contact: str,
    is_active: bool,
    db_path: Optional[str | Path] = None,
) -> None:
    require_permission(actor, "manage_vendors")
    if not is_valid_email(official_email):
        raise ValueError("Please enter a valid official email address.")
    domain = normalize_domain(verified_domain or official_email)
    repo.update_vendor_info(vendor_id, official_email, domain, trusted_contact, is_active, db_path=db_path)
    log_event(
        "VENDOR_UPDATED",
        "vendor",
        f"Updated non-sensitive vendor #{vendor_id} metadata (active={is_active}).",
        user_id=actor["user_id"],
        resource_id=vendor_id,
        db_path=db_path,
    )


def submit_payment_change_request(
    actor: Dict[str, Any],
    vendor_id: int,
    beneficiary_name: str,
    bank_account_number: str,
    ifsc_code: str,
    bank_name: str,
    reason: str,
    db_path: Optional[str | Path] = None,
) -> int:
    require_permission(actor, "submit_vendor_change")
    vendor = repo.get_vendor_by_id(vendor_id, db_path=db_path)
    if not vendor:
        raise ValueError("Vendor not found.")
    if not is_valid_account_number(bank_account_number):
        raise ValueError("Bank account number must contain 6–20 digits.")
    if not is_valid_ifsc(ifsc_code):
        raise ValueError("IFSC code must match format: 4 letters, '0', and 6 alphanumeric characters.")

    fp_data = prepare_fingerprint_record(
        vendor_name=vendor["vendor_name"],
        verified_domain=vendor["verified_domain"],
        beneficiary_name=beneficiary_name or vendor["vendor_name"],
        raw_account_number=bank_account_number,
        ifsc_code=ifsc_code,
    )
    req_id = repo.create_vendor_change_request(
        vendor_id=vendor_id,
        beneficiary_name=beneficiary_name or vendor["vendor_name"],
        encrypted_account_number=fp_data["encrypted_account_number"],
        account_hmac=fp_data["account_hmac"],
        account_last_four=fp_data["account_last_four"],
        ifsc_code=fp_data["ifsc_code"],
        bank_name=bank_name,
        reason=reason,
        requested_by=actor["user_id"],
        db_path=db_path,
    )
    log_event(
        "FINGERPRINT_CHANGE_REQUESTED",
        "vendor_change_request",
        f"Submitted pending payment change request #{req_id} for '{vendor['vendor_name']}' ({mask_account_from_last_four(fp_data['account_last_four'])}).",
        user_id=actor["user_id"],
        resource_id=req_id,
        db_path=db_path,
    )
    return req_id


def approve_payment_change_request(
    actor: Dict[str, Any],
    change_request_id: int,
    verification_method: str,
    verification_notes: str,
    enforce_separation_of_duties: bool = True,
    db_path: Optional[str | Path] = None,
) -> int:
    """Approve a pending vendor payment change and create a new versioned Payment Fingerprint."""
    require_permission(actor, "approve_vendor_change")
    req = repo.get_vendor_change_request(change_request_id, db_path=db_path)
    if not req:
        raise ValueError("Change request not found.")
    if req["status"] != "Pending Verification":
        raise ValueError("This change request has already been processed.")
    if enforce_separation_of_duties and int(req["requested_by"]) == int(actor["user_id"]):
        raise ValueError(
            "Separation of duties enforced: a different authorized user must approve this payment detail change."
        )
    if not verification_method.strip():
        raise ValueError("Independent verification method is required.")
    if not verification_notes.strip():
        raise ValueError("Verification notes/evidence summary are required.")

    vendor = repo.get_vendor_by_id(req["vendor_id"], db_path=db_path)
    if not vendor:
        raise ValueError("Associated vendor not found.")

    new_hash = compute_payment_fingerprint_hash(
        vendor_name=vendor["vendor_name"],
        verified_domain=vendor["verified_domain"],
        beneficiary_name=req["beneficiary_name"],
        account_hmac=req["account_hmac"],
        ifsc_code=req["ifsc_code"],
    )
    new_fp_id = repo.approve_vendor_change_request_tx(
        change_request_id=change_request_id,
        reviewed_by=actor["user_id"],
        verification_method=verification_method,
        verification_notes=verification_notes,
        new_fingerprint_hash=new_hash,
        db_path=db_path,
    )
    log_event(
        "FINGERPRINT_UPDATED",
        "vendor_fingerprint",
        f"Approved change request #{change_request_id} for '{vendor['vendor_name']}'. New active Payment Fingerprint #{new_fp_id}.",
        user_id=actor["user_id"],
        resource_id=new_fp_id,
        db_path=db_path,
    )
    return new_fp_id


def reject_payment_change_request(
    actor: Dict[str, Any],
    change_request_id: int,
    verification_notes: str,
    db_path: Optional[str | Path] = None,
) -> None:
    require_permission(actor, "approve_vendor_change")
    repo.reject_vendor_change_request_tx(
        change_request_id=change_request_id,
        reviewed_by=actor["user_id"],
        verification_notes=verification_notes or "Rejected during verification review.",
        db_path=db_path,
    )
    log_event(
        "FINGERPRINT_CHANGE_REJECTED",
        "vendor_change_request",
        f"Rejected vendor payment change request #{change_request_id}.",
        user_id=actor["user_id"],
        resource_id=change_request_id,
        db_path=db_path,
    )


def request_investigation(
    actor: Dict[str, Any],
    analysis_id: int,
    notes: str = "",
    db_path: Optional[str | Path] = None,
) -> int:
    require_permission(actor, "create_verification_request")
    vid = repo.create_verification_request(
        analysis_id=analysis_id,
        requested_by=actor["user_id"],
        status="Verification Required",
        notes=notes,
        db_path=db_path,
    )
    log_event(
        "VERIFICATION_REQUESTED",
        "verification_request",
        f"Created verification request #{vid} for analysis #{analysis_id}.",
        user_id=actor["user_id"],
        resource_id=vid,
        db_path=db_path,
    )
    return vid


def record_verification_decision(
    actor: Dict[str, Any],
    verification_id: int,
    status: str,
    verification_method: str,
    verification_notes: str,
    independently_verified: bool,
    checklist: Dict[str, bool],
    fraud_prevented_evidence: bool = False,
    db_path: Optional[str | Path] = None,
) -> None:
    """Record an internal human-in-the-loop verification/approval decision.

    Never executes or initiates real financial transfers.
    """
    require_permission(actor, "approve_or_reject_payment")
    if status not in VERIFICATION_STATUSES:
        raise ValueError(f"Unsupported verification status '{status}'.")
    if status in ("Verified Legitimate", "Approved for Normal Processing") and not independently_verified:
        raise ValueError(
            "You must confirm independent verification before marking this request legitimate or approved."
        )
    if status in ("Verified Legitimate", "Confirmed Fraud", "Rejected", "Approved for Normal Processing") and not verification_notes.strip():
        raise ValueError("Please record brief verification notes explaining this decision.")

    repo.update_verification_request(
        verification_id=verification_id,
        status=status,
        verification_method=verification_method,
        verification_notes=verification_notes,
        independently_verified=independently_verified,
        fraud_prevented_evidence=fraud_prevented_evidence,
        checklist=checklist,
        reviewed_by=actor["user_id"],
        db_path=db_path,
    )
    action = "VERIFICATION_DECISION"
    if status == "Confirmed Fraud":
        action = "PAYMENT_REJECTED_FRAUD"
    elif status == "Rejected":
        action = "PAYMENT_REJECTED"
    elif status == "Approved for Normal Processing":
        action = "PAYMENT_APPROVED_INTERNAL"

    log_event(
        action,
        "verification_request",
        f"Verification #{verification_id} updated to '{status}' (independent_verified={independently_verified}).",
        user_id=actor["user_id"],
        resource_id=verification_id,
        db_path=db_path,
    )
