"""Conversation history comparison module.

Tracks payment instructions across chronological email messages in a thread
to pinpoint the first message where suspicious changes appeared.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional

from core.email_parser import ParsedMessage
from core.fingerprint import normalize_beneficiary
from core.payment_extractor import ExtractedPaymentDetails
from utils.validators import format_minor_units, normalize_ifsc


@dataclass
class ThreadComparisonResult:
    previous_summary: Dict[str, Optional[str]] = field(default_factory=dict)
    latest_payment_message_seq: Optional[int] = None
    first_change_message_seq: Optional[int] = None
    account_changed_in_thread: bool = False
    ifsc_changed_in_thread: bool = False
    beneficiary_changed_in_thread: bool = False
    amount_changed_in_thread: bool = False
    amount_change_warning: str = ""
    change_descriptions: List[str] = field(default_factory=list)


def compare_thread_history(
    messages: List[ParsedMessage],
    extracted_by_seq: Dict[int, ExtractedPaymentDetails],
) -> ThreadComparisonResult:
    """Compare payment details across messages in chronological order."""
    res = ThreadComparisonResult()
    if not messages:
        return res

    baseline_msg: Optional[ParsedMessage] = None
    baseline_ext: Optional[ExtractedPaymentDetails] = None
    last_pay_msg: Optional[ParsedMessage] = None
    last_pay_ext: Optional[ExtractedPaymentDetails] = None
    last_amount: Optional[int] = None
    last_currency: str = "INR"

    for msg in messages:
        ext = extracted_by_seq.get(msg.sequence_number)
        if not ext:
            continue
        has_pay = bool(ext.bank_account_number or ext.ifsc_code or ext.beneficiary_name)

        # Track invoice amount discrepancy across messages (supplementary warning)
        if ext.payment_amount_minor_units is not None:
            if last_amount is not None and ext.payment_amount_minor_units != last_amount:
                res.amount_changed_in_thread = True
                res.amount_change_warning = (
                    f"Payment amount changed in message #{msg.sequence_number}: "
                    f"{format_minor_units(last_amount, last_currency)} → "
                    f"{format_minor_units(ext.payment_amount_minor_units, ext.currency)}."
                )
            last_amount = ext.payment_amount_minor_units
            last_currency = ext.currency

        if not has_pay:
            continue

        if baseline_msg is None:
            baseline_msg = msg
            baseline_ext = ext
            last_pay_msg = msg
            last_pay_ext = ext
            continue

        # Detect changes relative to earlier payment message in the same thread
        changed_here = False
        if (
            baseline_ext.bank_account_number
            and ext.bank_account_number
            and ext.bank_account_number != baseline_ext.bank_account_number
        ):
            res.account_changed_in_thread = True
            changed_here = True
            res.change_descriptions.append(
                f"Account changed in message #{msg.sequence_number} ({baseline_ext.masked_account} → {ext.masked_account})."
            )
        if (
            baseline_ext.ifsc_code
            and ext.ifsc_code
            and normalize_ifsc(ext.ifsc_code) != normalize_ifsc(baseline_ext.ifsc_code)
        ):
            res.ifsc_changed_in_thread = True
            changed_here = True
            res.change_descriptions.append(
                f"IFSC changed in message #{msg.sequence_number} ({baseline_ext.ifsc_code} → {ext.ifsc_code})."
            )
        if (
            baseline_ext.beneficiary_name
            and ext.beneficiary_name
            and normalize_beneficiary(ext.beneficiary_name) != normalize_beneficiary(baseline_ext.beneficiary_name)
        ):
            res.beneficiary_changed_in_thread = True
            changed_here = True
            res.change_descriptions.append(
                f"Beneficiary changed in message #{msg.sequence_number} "
                f"({baseline_ext.beneficiary_name} → {ext.beneficiary_name})."
            )

        if changed_here and res.first_change_message_seq is None:
            res.first_change_message_seq = msg.sequence_number

        last_pay_msg = msg
        last_pay_ext = ext

    if last_pay_msg:
        res.latest_payment_message_seq = last_pay_msg.sequence_number

    # Provide earlier message details for side-by-side comparison table
    if baseline_msg and baseline_ext and last_pay_msg and baseline_msg.sequence_number != last_pay_msg.sequence_number:
        res.previous_summary = {
            "sender_domain": baseline_msg.sender_domain or "—",
            "beneficiary_name": baseline_ext.beneficiary_name or "—",
            "masked_account": baseline_ext.masked_account,
            "ifsc_code": baseline_ext.ifsc_code or "—",
        }
    elif messages and last_pay_msg and len(messages) > 1:
        res.previous_summary = {
            "sender_domain": messages[0].sender_domain or "—",
            "beneficiary_name": "—",
            "masked_account": "—",
            "ifsc_code": "—",
        }

    return res
