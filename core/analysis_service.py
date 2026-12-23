"""End-to-end email thread analysis pipeline service for PayThread Guard.

Orchestrates:
  1. Parsing & preprocessing (raw text or uploaded .eml/.txt)
  2. Regex payment information extraction per message
  3. Sender identity & domain similarity analysis
  4. Rule-based NLP urgency / redirection analysis (+ optional ML signal)
  5. Conversation history comparison
  6. Active Payment Fingerprint comparison (HMAC-SHA256)
  7. Weighted risk scoring (0-100) + mandatory safety overrides
  8. Optional atomic persistence with deduplication & privacy mode
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from core.email_parser import ParsedMessage, ParsedThread, parse_raw_thread, parse_uploaded_files
from core.fingerprint import (
    FingerprintComparisonResult,
    compare_against_fingerprint,
    compute_account_hmac,
)
from core.nlp_engine import NLPAnalysisResult, analyze_message_language, get_ml_language_signal
from core.payment_extractor import ExtractedPaymentDetails, extract_payment_details
from core.risk_engine import RiskEvaluationResult, evaluate_risk
from core.sender_analysis import SenderAnalysisResult, analyze_sender
from core.thread_comparator import ThreadComparisonResult, compare_thread_history
from database import repositories as repo
from utils.audit import log_event
from utils.masking import mask_account_numbers_in_text
from utils.security import compute_sha256, encrypt_text


@dataclass
class AnalysisPackage:
    """Complete result object returned by the live detection engine."""

    parsed_thread: ParsedThread
    extracted_by_seq: Dict[int, ExtractedPaymentDetails]
    nlp_by_seq: Dict[int, NLPAnalysisResult]
    sender_by_seq: Dict[int, SenderAnalysisResult]
    thread_comparison: ThreadComparisonResult
    fp_comparison: FingerprintComparisonResult
    risk_result: RiskEvaluationResult
    ml_signal: Optional[Dict[str, object]]
    vendor_record: Optional[Dict[str, Any]]
    fingerprint_record: Optional[Dict[str, Any]]
    latest_payment_message: Optional[ParsedMessage]
    latest_payment_details: Optional[ExtractedPaymentDetails]
    primary_amount_minor_units: Optional[int]
    primary_currency: str
    primary_invoice_number: Optional[str]
    processing_time_ms: float
    input_hash: str
    stage_log: List[str] = field(default_factory=list)
    saved_analysis_id: Optional[int] = None


def _select_primary_message(
    messages: List[ParsedMessage],
    extracted_by_seq: Dict[int, ExtractedPaymentDetails],
    sender_by_seq: Dict[int, SenderAnalysisResult],
    nlp_by_seq: Dict[int, NLPAnalysisResult],
    verified_domain: Optional[str],
) -> Tuple[Optional[ParsedMessage], Optional[ExtractedPaymentDetails]]:
    """Select the latest relevant payment request message in the thread.

    Avoids picking a simple buyer acknowledgment ("Received, will process") over
    the actual supplier payment request/change message.
    """
    if not messages:
        return None, None

    # Candidates with payment info (account/IFSC/beneficiary)
    pay_candidates = [
        m
        for m in messages
        if extracted_by_seq[m.sequence_number].bank_account_number
        or extracted_by_seq[m.sequence_number].ifsc_code
        or extracted_by_seq[m.sequence_number].beneficiary_name
    ]
    if pay_candidates:
        return pay_candidates[-1], extracted_by_seq[pay_candidates[-1].sequence_number]

    # Next prefer any message from an external/non-buyer domain with urgency/redirection or invoice amount
    rich_candidates = [
        m
        for m in messages
        if extracted_by_seq[m.sequence_number].payment_amount_minor_units is not None
        or nlp_by_seq[m.sequence_number].has_urgency
        or nlp_by_seq[m.sequence_number].has_redirection_intent
    ]
    if rich_candidates:
        return rich_candidates[-1], extracted_by_seq[rich_candidates[-1].sequence_number]

    # Default to latest message
    return messages[-1], extracted_by_seq[messages[-1].sequence_number]


def run_thread_analysis(
    raw_text: Optional[str] = None,
    uploaded_files: Optional[List[Tuple[str, bytes]]] = None,
    preparsed_thread: Optional[ParsedThread] = None,
    vendor_id: Optional[int] = None,
    verified_fp_override: Optional[Dict[str, Any]] = None,
    db_path: Optional[str | Path] = None,
) -> AnalysisPackage:
    """Execute the full PayThread Guard detection pipeline without artificial delays."""
    t0 = time.perf_counter()
    stage_log: List[str] = []

    # Stage 1: Parse email messages
    if preparsed_thread is not None:
        parsed_thread = preparsed_thread
        hash_source = "\n---\n".join(f"{m.sender_email}|{m.sent_at}|{m.active_body}" for m in parsed_thread.messages)
    elif uploaded_files:
        parsed_thread = parse_uploaded_files(uploaded_files)
        hash_source = "\n---\n".join(
            f"{name}:{len(data)}" for name, data in uploaded_files
        ) + "|" + "|".join(m.active_body for m in parsed_thread.messages)
    else:
        content = (raw_text or "").strip()
        if not content:
            raise ValueError("Email thread input cannot be empty.")
        parsed_thread = parse_raw_thread(content)
        hash_source = content

    if not parsed_thread.messages:
        raise ValueError("No valid email messages could be parsed from the supplied input.")
    stage_log.append(f"Parsed {len(parsed_thread.messages)} message(s) (removed {parsed_thread.duplicate_messages_removed} duplicate(s)).")

    # Resolve verified vendor & active Payment Fingerprint
    vendor_record: Optional[Dict[str, Any]] = None
    fp_record: Optional[Dict[str, Any]] = None
    if verified_fp_override is not None:
        fp_record = verified_fp_override
        vendor_record = {
            "vendor_id": verified_fp_override.get("vendor_id"),
            "vendor_name": verified_fp_override.get("vendor_name"),
            "verified_domain": verified_fp_override.get("verified_domain"),
            "official_email": verified_fp_override.get("official_email", ""),
            "trusted_contact": verified_fp_override.get("trusted_contact", ""),
            "verification_status": verified_fp_override.get("verification_status", "Verified"),
        }
    elif vendor_id is not None:
        vendor_record = repo.get_vendor_by_id(vendor_id, db_path=db_path)
        if vendor_record:
            fp_record = repo.get_active_fingerprint(vendor_id, db_path=db_path)

    verified_domain = str(fp_record["verified_domain"]) if fp_record else None
    vendor_name = str(vendor_record["vendor_name"]) if vendor_record else None

    # Stage 2: Extract payment information per message (active body ONLY — excludes quoted replies)
    extracted_by_seq: Dict[int, ExtractedPaymentDetails] = {}
    extraction_warnings: List[str] = []
    for msg in parsed_thread.messages:
        ext = extract_payment_details(msg.active_body, msg.subject)
        extracted_by_seq[msg.sequence_number] = ext
        extraction_warnings.extend(ext.warnings)
    stage_log.append("Extracted structured payment information (leading zeros preserved; quoted replies isolated).")

    # Stage 3: Sender identity analysis per message
    sender_by_seq: Dict[int, SenderAnalysisResult] = {}
    for msg in parsed_thread.messages:
        sender_by_seq[msg.sequence_number] = analyze_sender(
            sender_email=msg.sender_email,
            verified_domain=verified_domain,
            display_name=msg.sender_display_name,
            reply_to=msg.reply_to,
            vendor_name=vendor_name,
            auth_results_header=msg.auth_results_header,
        )
    stage_log.append("Analyzed sender identity, domain similarity, and Reply-To consistency.")

    # Stage 4: NLP language analysis per message
    nlp_by_seq: Dict[int, NLPAnalysisResult] = {}
    for msg in parsed_thread.messages:
        nlp_by_seq[msg.sequence_number] = analyze_message_language(msg.active_body, msg.subject)

    # Identify primary latest payment request message
    latest_msg, latest_ext = _select_primary_message(
        parsed_thread.messages, extracted_by_seq, sender_by_seq, nlp_by_seq, verified_domain
    )
    assert latest_msg is not None and latest_ext is not None

    # Aggregate NLP evidence across non-buyer messages (prefer messages with sender != buyer reply)
    combined_nlp = NLPAnalysisResult()
    for msg in parsed_thread.messages:
        m_nlp = nlp_by_seq[msg.sequence_number]
        if m_nlp.has_urgency:
            combined_nlp.has_urgency = True
            combined_nlp.urgency_evidence.extend(m_nlp.urgency_evidence)
        if m_nlp.has_redirection_intent:
            combined_nlp.has_redirection_intent = True
            combined_nlp.redirection_evidence.extend(m_nlp.redirection_evidence)
        if m_nlp.has_secrecy_or_bypass:
            combined_nlp.has_secrecy_or_bypass = True
            combined_nlp.secrecy_evidence.extend(m_nlp.secrecy_evidence)
        combined_nlp.negated_urgency_notes.extend(m_nlp.negated_urgency_notes)

    ml_signal = get_ml_language_signal(f"{latest_msg.subject}\n{latest_msg.active_body}")
    combined_nlp.ml_signal = ml_signal

    # Stage 5: Compare conversation history
    thread_comp = compare_thread_history(parsed_thread.messages, extracted_by_seq)
    stage_log.append("Compared payment instructions across chronological email messages.")

    # Stage 6: Verify Payment Fingerprint
    primary_sender = sender_by_seq[latest_msg.sequence_number]
    fp_comp = compare_against_fingerprint(
        verified_fp=fp_record,
        sender_domain=primary_sender.sender_domain,
        domain_mismatch=primary_sender.domain_mismatch,
        previous_details=thread_comp.previous_summary,
        latest_details={
            "bank_account_number": latest_ext.bank_account_number,
            "is_account_masked": latest_ext.is_account_masked,
            "masked_account": latest_ext.masked_account,
            "ifsc_code": latest_ext.ifsc_code,
            "beneficiary_name": latest_ext.beneficiary_name,
        },
    )
    stage_log.append("Compared latest payment request against active Payment Fingerprint (HMAC-SHA256).")

    # Stage 7: Calculate weighted risk score & mandatory verification rules
    risk_result = evaluate_risk(
        fp_result=fp_comp,
        sender_result=primary_sender,
        nlp_result=combined_nlp,
        thread_result=thread_comp,
        latest_payment_seq=latest_msg.sequence_number,
        has_order_uncertainty=parsed_thread.order_uncertain,
        order_warning=parsed_thread.order_warning,
        extraction_warnings=extraction_warnings,
    )
    stage_log.append(f"Calculated explainable risk score: {risk_result.risk_score}/100 ({risk_result.risk_category}).")
    stage_log.append("Generated verification requirements and security recommendations.")

    # Resolve primary amount & invoice number (latest non-null across thread)
    primary_amount = latest_ext.payment_amount_minor_units
    primary_currency = latest_ext.currency or "INR"
    primary_invoice = latest_ext.invoice_number
    for m in reversed(parsed_thread.messages):
        e = extracted_by_seq[m.sequence_number]
        if primary_amount is None and e.payment_amount_minor_units is not None:
            primary_amount = e.payment_amount_minor_units
            primary_currency = e.currency or "INR"
        if not primary_invoice and e.invoice_number:
            primary_invoice = e.invoice_number

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    input_hash = compute_sha256(f"v1|{vendor_id or 0}|{hash_source}")

    return AnalysisPackage(
        parsed_thread=parsed_thread,
        extracted_by_seq=extracted_by_seq,
        nlp_by_seq=nlp_by_seq,
        sender_by_seq=sender_by_seq,
        thread_comparison=thread_comp,
        fp_comparison=fp_comp,
        risk_result=risk_result,
        ml_signal=ml_signal,
        vendor_record=vendor_record,
        fingerprint_record=fp_record,
        latest_payment_message=latest_msg,
        latest_payment_details=latest_ext,
        primary_amount_minor_units=primary_amount,
        primary_currency=primary_currency,
        primary_invoice_number=primary_invoice,
        processing_time_ms=elapsed_ms,
        input_hash=input_hash,
        stage_log=stage_log,
    )


def persist_analysis(
    pkg: AnalysisPackage,
    user: Optional[Dict[str, Any]],
    source_type: str = "paste",
    privacy_mode: bool = False,
    is_demo: bool = False,
    workspace_id: str = "main",
    deduplicate: bool = True,
    initial_verification_status: Optional[str] = None,
    created_at_override: Optional[str] = None,
    db_path: Optional[str | Path] = None,
) -> int:
    """Persist an AnalysisPackage atomically to SQLite and emit a sanitized audit event."""
    if deduplicate:
        existing = repo.find_recent_analysis_by_hash(
            pkg.input_hash, workspace_id=workspace_id, db_path=db_path
        )
        if existing:
            pkg.saved_analysis_id = int(existing["analysis_id"])
            return pkg.saved_analysis_id

    messages_payload: List[Dict[str, Any]] = []
    for msg in pkg.parsed_thread.messages:
        ext = pkg.extracted_by_seq[msg.sequence_number]
        m_nlp = pkg.nlp_by_seq[msg.sequence_number]
        safe_masked_body = mask_account_numbers_in_text(msg.active_body)
        enc_body = None if privacy_mode else encrypt_text(msg.active_body)
        acct_hmac = (
            compute_account_hmac(ext.bank_account_number)
            if (ext.bank_account_number and not ext.is_account_masked)
            else None
        )
        messages_payload.append(
            {
                "original_message_id": msg.original_message_id,
                "sender_email": msg.sender_email,
                "sender_display_name": msg.sender_display_name,
                "recipient_email": msg.recipient_email,
                "reply_to": msg.reply_to,
                "subject": msg.subject,
                "encrypted_body": enc_body,
                "masked_body": "[Raw body omitted — Privacy Mode enabled]" if privacy_mode else safe_masked_body,
                "sent_at": msg.sent_at,
                "sequence_number": msg.sequence_number,
                "is_quoted": False,
                "order_uncertain": msg.order_uncertain,
                "extracted_details": {
                    "beneficiary_name": ext.beneficiary_name,
                    "account_hmac": acct_hmac,
                    "account_last_four": ext.account_last_four,
                    "is_account_masked": ext.is_account_masked,
                    "ifsc_code": ext.ifsc_code,
                    "bank_name": ext.bank_name,
                    "payment_amount_minor_units": ext.payment_amount_minor_units,
                    "currency": ext.currency,
                    "invoice_number": ext.invoice_number,
                    "due_date": ext.due_date,
                    "extraction_status": ext.extraction_status,
                    "payment_instruction": mask_account_numbers_in_text(ext.payment_instruction or "")[:240],
                    "is_redirection_intent": m_nlp.has_redirection_intent,
                },
            }
        )

    comparison_snapshot = [
        {
            "field": r.field_name,
            "verified": r.verified_value,
            "previous": r.previous_email_value,
            "latest": r.latest_email_value,
            "status": r.status,
        }
        for r in pkg.fp_comparison.rows
    ]

    indicators_payload = [
        {
            "indicator_type": ind.indicator_type,
            "explanation": ind.explanation,
            "masked_evidence": ind.masked_evidence,
            "score_contribution": ind.score_contribution,
            "message_sequence": ind.message_sequence,
            "is_supplementary": ind.is_supplementary,
        }
        for ind in pkg.risk_result.indicators
    ]

    # Auto-create Verification Required queue item when flagged
    auto_vr_status = initial_verification_status
    if auto_vr_status is None and pkg.risk_result.verification_required:
        auto_vr_status = (
            "Verification Required"
            if pkg.risk_result.risk_category in ("Medium Risk", "High Risk")
            else "Pending Review"
        )

    thread_data = {
        "vendor_id": pkg.vendor_record["vendor_id"] if pkg.vendor_record else None,
        "subject": pkg.parsed_thread.subject,
        "uploaded_by": user["user_id"] if user else None,
        "source_type": source_type,
        "is_demo": is_demo,
        "workspace_id": workspace_id,
    }
    analysis_data = {
        "vendor_id": pkg.vendor_record["vendor_id"] if pkg.vendor_record else None,
        "fingerprint_id": pkg.fingerprint_record["fingerprint_id"] if pkg.fingerprint_record else None,
        "analyzed_by": user["user_id"] if user else None,
        "risk_score": pkg.risk_result.risk_score,
        "risk_category": pkg.risk_result.risk_category,
        "payment_amount_minor_units": pkg.primary_amount_minor_units,
        "currency": pkg.primary_currency,
        "invoice_number": pkg.primary_invoice_number,
        "verification_required": pkg.risk_result.verification_required,
        "verification_reasons": pkg.risk_result.verification_reasons,
        "recommendation": pkg.risk_result.recommendation,
        "supplementary_warnings": pkg.risk_result.supplementary_warnings,
        "comparison_snapshot": comparison_snapshot,
        "ml_signal": pkg.ml_signal,
        "processing_time_ms": pkg.processing_time_ms,
        "algorithm_version": pkg.risk_result.algorithm_version,
        "input_hash": pkg.input_hash,
        "privacy_mode": privacy_mode,
        "is_demo": is_demo,
        "workspace_id": workspace_id,
        "created_at": created_at_override,
    }

    analysis_id = repo.save_full_analysis_tx(
        thread_data=thread_data,
        messages_data=messages_payload,
        analysis_data=analysis_data,
        indicators_data=indicators_payload,
        initial_verification_status=auto_vr_status,
        db_path=db_path,
    )
    pkg.saved_analysis_id = analysis_id

    if not is_demo:
        log_event(
            "EMAIL_ANALYSIS",
            "analysis",
            (
                f"Analyzed thread '{pkg.parsed_thread.subject[:80]}' "
                f"(score={pkg.risk_result.risk_score}, category={pkg.risk_result.risk_category}, "
                f"verification_required={pkg.risk_result.verification_required}, privacy_mode={privacy_mode})."
            ),
            user_id=user["user_id"] if user else None,
            resource_id=analysis_id,
            db_path=db_path,
        )
    return analysis_id
