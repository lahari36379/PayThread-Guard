"""Weighted Risk Scoring Engine & Mandatory Safety Override rules.

Scoring weights (illustrative prototype values — NOT scientifically validated
fraud probabilities):
  - Bank account mismatch:                 40
  - Sender domain mismatch:                20
  - IFSC mismatch:                         15
  - Unexpected payment instruction change: 15
  - Urgent payment language:               10
  Maximum score:                          100

Each indicator contributes its weight AT MOST ONCE per analysis.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional

from core.fingerprint import FingerprintComparisonResult
from core.nlp_engine import NLPAnalysisResult
from core.sender_analysis import SenderAnalysisResult
from core.thread_comparator import ThreadComparisonResult

ALGORITHM_VERSION = "1.0.0"

WEIGHT_ACCOUNT_MISMATCH = 40
WEIGHT_IFSC_MISMATCH = 15
WEIGHT_SENDER_DOMAIN_MISMATCH = 20
WEIGHT_URGENT_LANGUAGE = 10
WEIGHT_INSTRUCTION_CHANGE = 15

PROTOTYPE_DISCLAIMER = (
    "Risk weights and classification thresholds (Low 0–29, Medium 30–59, High 60–100) "
    "are illustrative prototype values, not scientifically validated fraud probabilities."
)


@dataclass
class RiskIndicatorItem:
    indicator_type: str
    explanation: str
    masked_evidence: str
    score_contribution: int
    message_sequence: Optional[int] = None
    is_supplementary: bool = False


@dataclass
class RiskEvaluationResult:
    risk_score: int
    risk_category: str  # Low Risk | Medium Risk | High Risk
    verification_required: bool
    verification_reasons: List[str] = field(default_factory=list)
    recommendation: str = ""
    indicators: List[RiskIndicatorItem] = field(default_factory=list)
    supplementary_warnings: List[str] = field(default_factory=list)
    score_breakdown: Dict[str, int] = field(default_factory=dict)
    algorithm_version: str = ALGORITHM_VERSION


def classify_risk(score: int) -> str:
    """Classify integer risk score 0–100 using exact hackathon boundaries."""
    bounded = max(0, min(100, int(score)))
    if bounded <= 29:
        return "Low Risk"
    if bounded <= 59:
        return "Medium Risk"
    return "High Risk"


def build_recommendation(
    category: str,
    verification_required: bool,
    has_verified_vendor: bool,
    account_mismatch: bool,
    ifsc_mismatch: bool,
    domain_mismatch: bool,
    beneficiary_mismatch: bool,
    payment_missing: bool,
) -> str:
    """Generate clear, actionable recommendations tied to actual detected indicators."""
    if not has_verified_vendor:
        return (
            "Hold payment and verify vendor identity manually through official company onboarding records "
            "before creating a trusted Payment Fingerprint."
        )
    if category == "High Risk":
        if account_mismatch or ifsc_mismatch or beneficiary_mismatch:
            return (
                "Hold the payment request. Perform independent verification using the vendor's previously "
                "trusted contact channel (never a phone number or email supplied only in the suspicious message), "
                "and escalate to the Payment Approver or cybersecurity team."
            )
        return (
            "Hold the payment request. Perform independent verification and escalate to the Payment Approver "
            "or cybersecurity team."
        )
    if category == "Medium Risk":
        return (
            "Additional verification recommended before release. Review sender identity, compare payment details "
            "with the verified vendor record, and confirm via a previously trusted contact channel."
        )
    if verification_required:
        if domain_mismatch:
            return (
                "Numerical risk score is Low, but a sender domain mismatch was detected. "
                "Perform additional sender verification via a previously trusted channel before trusting this request."
            )
        if beneficiary_mismatch:
            return (
                "Beneficiary name differs from the verified vendor record. Independently verify "
                "before processing payment."
            )
        if payment_missing:
            return (
                "Insufficient payment details extracted to confirm authenticity. Request the complete invoice "
                "or verify against the active vendor Payment Fingerprint before payment approval."
            )
        return (
            "Independent verification is required due to flagged safety conditions. "
            "Confirm through a previously trusted contact method before releasing funds."
        )
    return (
        "Routine review. No major suspicious changes detected against the active Payment Fingerprint. "
        "Follow normal payment approval procedures (a low score does not guarantee authenticity)."
    )


def evaluate_risk(
    fp_result: FingerprintComparisonResult,
    sender_result: SenderAnalysisResult,
    nlp_result: NLPAnalysisResult,
    thread_result: ThreadComparisonResult,
    latest_payment_seq: Optional[int] = None,
    has_order_uncertainty: bool = False,
    order_warning: str = "",
    extraction_warnings: Optional[List[str]] = None,
) -> RiskEvaluationResult:
    """Compute exact weighted risk score (capped at 100) plus mandatory safety overrides."""
    indicators: List[RiskIndicatorItem] = []
    supplementary_warnings: List[str] = []

    breakdown: Dict[str, int] = {
        "Bank account mismatch": 0,
        "IFSC mismatch": 0,
        "Sender domain mismatch": 0,
        "Urgent payment language": 0,
        "Unexpected payment instruction change": 0,
    }

    # 1. Bank account mismatch (+40, max once)
    if fp_result.has_verified_vendor and fp_result.account_mismatch:
        breakdown["Bank account mismatch"] = WEIGHT_ACCOUNT_MISMATCH
        indicators.append(
            RiskIndicatorItem(
                indicator_type="Bank account mismatch",
                explanation="Requested bank account number does not match the active verified Payment Fingerprint.",
                masked_evidence=fp_result.evidence.get("account", "Account mismatch detected."),
                score_contribution=WEIGHT_ACCOUNT_MISMATCH,
                message_sequence=thread_result.first_change_message_seq or latest_payment_seq,
            )
        )

    # 2. IFSC mismatch (+15, max once)
    if fp_result.has_verified_vendor and fp_result.ifsc_mismatch:
        breakdown["IFSC mismatch"] = WEIGHT_IFSC_MISMATCH
        indicators.append(
            RiskIndicatorItem(
                indicator_type="IFSC mismatch",
                explanation="Requested IFSC code does not match the vendor's verified IFSC code.",
                masked_evidence=fp_result.evidence.get("ifsc", "IFSC mismatch detected."),
                score_contribution=WEIGHT_IFSC_MISMATCH,
                message_sequence=thread_result.first_change_message_seq or latest_payment_seq,
            )
        )

    # 3. Sender domain mismatch (+20, max once)
    if fp_result.has_verified_vendor and sender_result.domain_mismatch:
        breakdown["Sender domain mismatch"] = WEIGHT_SENDER_DOMAIN_MISMATCH
        label = (
            "Look-alike sender domain detected relative to verified vendor domain."
            if sender_result.is_lookalike
            else "Sender email domain does not match the verified vendor domain."
        )
        indicators.append(
            RiskIndicatorItem(
                indicator_type="Sender domain mismatch",
                explanation=label,
                masked_evidence=sender_result.evidence,
                score_contribution=WEIGHT_SENDER_DOMAIN_MISMATCH,
                message_sequence=latest_payment_seq,
            )
        )

    # 4. Urgent payment language (+10, max once regardless of repeated phrases)
    if nlp_result.has_urgency:
        breakdown["Urgent payment language"] = WEIGHT_URGENT_LANGUAGE
        first_ev = nlp_result.urgency_evidence[0]
        extra = (
            f" (+{len(nlp_result.urgency_evidence) - 1} additional urgency cue(s); weight applied once.)"
            if len(nlp_result.urgency_evidence) > 1
            else ""
        )
        indicators.append(
            RiskIndicatorItem(
                indicator_type="Urgent payment language",
                explanation=f"Urgent or manipulative payment-related language detected.{extra}",
                masked_evidence=f'"{first_ev.sentence}"',
                score_contribution=WEIGHT_URGENT_LANGUAGE,
                message_sequence=latest_payment_seq,
            )
        )

    # 5. Unexpected payment instruction change (+15, max once)
    explicit_change = (
        nlp_result.has_redirection_intent
        or thread_result.account_changed_in_thread
        or thread_result.ifsc_changed_in_thread
        or thread_result.beneficiary_changed_in_thread
    )
    if explicit_change:
        breakdown["Unexpected payment instruction change"] = WEIGHT_INSTRUCTION_CHANGE
        if nlp_result.redirection_evidence:
            ev_text = f'"{nlp_result.redirection_evidence[0].sentence}"'
        elif thread_result.change_descriptions:
            ev_text = " | ".join(thread_result.change_descriptions)
        else:
            ev_text = "Payment instruction redirection detected in conversation."
        indicators.append(
            RiskIndicatorItem(
                indicator_type="Unexpected payment instruction change",
                explanation=(
                    "Explicit redirection or change in payment destination, beneficiary, or "
                    "payment instructions was detected."
                ),
                masked_evidence=ev_text,
                score_contribution=WEIGHT_INSTRUCTION_CHANGE,
                message_sequence=thread_result.first_change_message_seq or latest_payment_seq,
            )
        )

    # Total score (capped at 100)
    raw_total = sum(breakdown.values())
    total_score = min(100, max(0, raw_total))
    category = classify_risk(total_score)

    # Supplementary warnings (do NOT silently alter the original 5 scoring weights)
    if sender_result.reply_to_mismatch:
        msg = f"Reply-To mismatch: replies directed to '{sender_result.reply_to}' instead of '{sender_result.sender_email}'."
        supplementary_warnings.append(msg)
        indicators.append(
            RiskIndicatorItem(
                indicator_type="Reply-To mismatch (supplementary)",
                explanation="Reply-To address differs from the sender or verified vendor domain.",
                masked_evidence=msg,
                score_contribution=0,
                message_sequence=latest_payment_seq,
                is_supplementary=True,
            )
        )
    if sender_result.display_name_inconsistency:
        supplementary_warnings.append(
            f"Display name '{sender_result.display_name}' may impersonate the vendor while sent from '{sender_result.sender_domain}'."
        )
    if fp_result.beneficiary_mismatch:
        msg = fp_result.evidence.get("beneficiary", "Beneficiary name differs from verified record.")
        supplementary_warnings.append(f"Beneficiary mismatch: {msg}")
        indicators.append(
            RiskIndicatorItem(
                indicator_type="Beneficiary mismatch (supplementary)",
                explanation="Beneficiary name does not match the active verified Payment Fingerprint.",
                masked_evidence=msg,
                score_contribution=0,
                message_sequence=latest_payment_seq,
                is_supplementary=True,
            )
        )
    if thread_result.amount_changed_in_thread and thread_result.amount_change_warning:
        supplementary_warnings.append(thread_result.amount_change_warning)
        indicators.append(
            RiskIndicatorItem(
                indicator_type="Amount change in thread (supplementary)",
                explanation="Invoice payment amount changed across messages in the same thread.",
                masked_evidence=thread_result.amount_change_warning,
                score_contribution=0,
                message_sequence=latest_payment_seq,
                is_supplementary=True,
            )
        )
    if nlp_result.has_secrecy_or_bypass:
        for ev in nlp_result.secrecy_evidence:
            supplementary_warnings.append(f'Secrecy / verification-bypass cue: "{ev.sentence}"')
    if has_order_uncertainty and order_warning:
        supplementary_warnings.append(f"Chronology warning: {order_warning}")
    for w in extraction_warnings or []:
        supplementary_warnings.append(w)

    # Mandatory Safety Override (kept separate from numerical risk score)
    verification_reasons: List[str] = []
    if not fp_result.has_verified_vendor:
        verification_reasons.append("Vendor identity is unverified (no active Payment Fingerprint).")
    if fp_result.account_mismatch:
        verification_reasons.append("Changed bank account number requires independent verification.")
    if fp_result.account_uncertain:
        verification_reasons.append("Masked or ambiguous bank account number cannot confirm equality.")
    if fp_result.ifsc_mismatch:
        verification_reasons.append("Changed IFSC code requires independent verification.")
    if fp_result.beneficiary_mismatch:
        verification_reasons.append("Changed beneficiary name requires independent verification.")
    if sender_result.domain_mismatch:
        verification_reasons.append("Sender domain mismatch requires additional sender verification.")
    if sender_result.reply_to_mismatch:
        verification_reasons.append("Reply-To mismatch requires verification before responding or paying.")
    if fp_result.has_verified_vendor and (fp_result.account_missing or fp_result.ifsc_missing):
        verification_reasons.append("Missing or incomplete payment details cannot be treated as confirmed safe.")
    if category == "High Risk" and not verification_reasons:
        verification_reasons.append("High risk score requires independent verification before approval.")

    verification_required = len(verification_reasons) > 0
    recommendation = build_recommendation(
        category=category,
        verification_required=verification_required,
        has_verified_vendor=fp_result.has_verified_vendor,
        account_mismatch=fp_result.account_mismatch,
        ifsc_mismatch=fp_result.ifsc_mismatch,
        domain_mismatch=sender_result.domain_mismatch,
        beneficiary_mismatch=fp_result.beneficiary_mismatch,
        payment_missing=(fp_result.account_missing or fp_result.ifsc_missing),
    )

    return RiskEvaluationResult(
        risk_score=total_score,
        risk_category=category,
        verification_required=verification_required,
        verification_reasons=verification_reasons,
        recommendation=recommendation,
        indicators=indicators,
        supplementary_warnings=supplementary_warnings,
        score_breakdown=breakdown,
        algorithm_version=ALGORITHM_VERSION,
    )
