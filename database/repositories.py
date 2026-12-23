"""Data access repositories for PayThread Guard using parameterized SQL queries."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from database.connection import get_db


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _row_to_dict(row: Any) -> Optional[Dict[str, Any]]:
    return dict(row) if row is not None else None


# ---------------------------------------------------------------------------
# Users
# ---------------------------------------------------------------------------


def get_user_by_email(email: str, db_path: Optional[str | Path] = None) -> Optional[Dict[str, Any]]:
    with get_db(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM users WHERE LOWER(email) = LOWER(?)", (email.strip(),)
        ).fetchone()
        return _row_to_dict(row)


def get_user_by_id(user_id: int, db_path: Optional[str | Path] = None) -> Optional[Dict[str, Any]]:
    with get_db(db_path) as conn:
        row = conn.execute("SELECT * FROM users WHERE user_id = ?", (user_id,)).fetchone()
        return _row_to_dict(row)


def list_users(db_path: Optional[str | Path] = None) -> List[Dict[str, Any]]:
    with get_db(db_path) as conn:
        rows = conn.execute(
            """
            SELECT user_id, full_name, email, role, is_active, failed_attempts,
                   locked_until, created_at, last_login
            FROM users
            ORDER BY created_at DESC
            """
        ).fetchall()
        return [dict(r) for r in rows]


def create_user(
    full_name: str,
    email: str,
    password_hash: str,
    role: str,
    is_active: bool = True,
    db_path: Optional[str | Path] = None,
) -> int:
    with get_db(db_path) as conn:
        cur = conn.execute(
            """
            INSERT INTO users (full_name, email, password_hash, role, is_active, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (full_name.strip(), email.strip().lower(), password_hash, role, int(is_active), _utc_now()),
        )
        return int(cur.lastrowid)


def update_user_login_state(
    user_id: int,
    failed_attempts: int,
    locked_until: Optional[str],
    last_login: Optional[str] = None,
    db_path: Optional[str | Path] = None,
) -> None:
    with get_db(db_path) as conn:
        if last_login:
            conn.execute(
                """
                UPDATE users
                SET failed_attempts = ?, locked_until = ?, last_login = ?
                WHERE user_id = ?
                """,
                (failed_attempts, locked_until, last_login, user_id),
            )
        else:
            conn.execute(
                """
                UPDATE users
                SET failed_attempts = ?, locked_until = ?
                WHERE user_id = ?
                """,
                (failed_attempts, locked_until, user_id),
            )


def update_user_role_or_status(
    user_id: int,
    role: Optional[str] = None,
    is_active: Optional[bool] = None,
    full_name: Optional[str] = None,
    db_path: Optional[str | Path] = None,
) -> None:
    fields: List[str] = []
    params: List[Any] = []
    if role is not None:
        fields.append("role = ?")
        params.append(role)
    if is_active is not None:
        fields.append("is_active = ?")
        params.append(int(is_active))
    if full_name is not None:
        fields.append("full_name = ?")
        params.append(full_name.strip())
    if not fields:
        return
    params.append(user_id)
    with get_db(db_path) as conn:
        conn.execute(f"UPDATE users SET {', '.join(fields)} WHERE user_id = ?", tuple(params))


def update_user_password(
    user_id: int, password_hash: str, db_path: Optional[str | Path] = None
) -> None:
    with get_db(db_path) as conn:
        conn.execute(
            "UPDATE users SET password_hash = ?, failed_attempts = 0, locked_until = NULL WHERE user_id = ?",
            (password_hash, user_id),
        )


# ---------------------------------------------------------------------------
# Vendors & Fingerprints
# ---------------------------------------------------------------------------


def list_vendors(
    active_only: bool = False,
    search: str = "",
    db_path: Optional[str | Path] = None,
) -> List[Dict[str, Any]]:
    query = """
        SELECT v.*,
               fp.fingerprint_id,
               fp.beneficiary_name,
               fp.account_last_four,
               fp.ifsc_code,
               fp.bank_name,
               fp.version AS fingerprint_version,
               fp.fingerprint_hash,
               fp.verified_at AS fingerprint_verified_at
        FROM vendors v
        LEFT JOIN vendor_fingerprints fp
               ON fp.vendor_id = v.vendor_id AND fp.is_active = 1
        WHERE 1 = 1
    """
    params: List[Any] = []
    if active_only:
        query += " AND v.is_active = 1"
    if search.strip():
        like = f"%{search.strip()}%"
        query += " AND (v.vendor_name LIKE ? OR v.official_email LIKE ? OR v.verified_domain LIKE ?)"
        params.extend([like, like, like])
    query += " ORDER BY v.vendor_name ASC"
    with get_db(db_path) as conn:
        return [dict(r) for r in conn.execute(query, tuple(params)).fetchall()]


def get_vendor_by_id(vendor_id: int, db_path: Optional[str | Path] = None) -> Optional[Dict[str, Any]]:
    with get_db(db_path) as conn:
        row = conn.execute("SELECT * FROM vendors WHERE vendor_id = ?", (vendor_id,)).fetchone()
        return _row_to_dict(row)


def get_vendor_by_name(vendor_name: str, db_path: Optional[str | Path] = None) -> Optional[Dict[str, Any]]:
    with get_db(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM vendors WHERE LOWER(vendor_name) = LOWER(?)", (vendor_name.strip(),)
        ).fetchone()
        return _row_to_dict(row)


def create_vendor_with_fingerprint(
    vendor_name: str,
    official_email: str,
    verified_domain: str,
    trusted_contact: str,
    verification_status: str,
    beneficiary_name: str,
    encrypted_account_number: str,
    account_hmac: str,
    account_last_four: str,
    ifsc_code: str,
    bank_name: str,
    fingerprint_hash: str,
    verified_by: Optional[int] = None,
    is_demo: bool = False,
    db_path: Optional[str | Path] = None,
) -> Tuple[int, int]:
    now = _utc_now()
    with get_db(db_path) as conn:
        cur = conn.execute(
            """
            INSERT INTO vendors (
                vendor_name, official_email, verified_domain, trusted_contact,
                verification_status, is_active, is_demo, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?)
            """,
            (
                vendor_name.strip(),
                official_email.strip().lower(),
                verified_domain.strip().lower(),
                trusted_contact.strip(),
                verification_status,
                int(is_demo),
                now,
                now,
            ),
        )
        vendor_id = int(cur.lastrowid)
        fp_cur = conn.execute(
            """
            INSERT INTO vendor_fingerprints (
                vendor_id, beneficiary_name, encrypted_account_number,
                account_hmac, account_last_four, ifsc_code, bank_name,
                fingerprint_hash, version, verified_by, verified_at, is_active, change_reason
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, 1, 'Initial Verified Baseline')
            """,
            (
                vendor_id,
                beneficiary_name.strip(),
                encrypted_account_number,
                account_hmac,
                account_last_four,
                ifsc_code.strip().upper(),
                bank_name.strip(),
                fingerprint_hash,
                verified_by,
                now,
            ),
        )
        return vendor_id, int(fp_cur.lastrowid)


def update_vendor_info(
    vendor_id: int,
    official_email: str,
    verified_domain: str,
    trusted_contact: str,
    is_active: bool,
    db_path: Optional[str | Path] = None,
) -> None:
    with get_db(db_path) as conn:
        conn.execute(
            """
            UPDATE vendors
            SET official_email = ?, verified_domain = ?, trusted_contact = ?,
                is_active = ?, updated_at = ?
            WHERE vendor_id = ?
            """,
            (
                official_email.strip().lower(),
                verified_domain.strip().lower(),
                trusted_contact.strip(),
                int(is_active),
                _utc_now(),
                vendor_id,
            ),
        )


def get_active_fingerprint(
    vendor_id: int, db_path: Optional[str | Path] = None
) -> Optional[Dict[str, Any]]:
    with get_db(db_path) as conn:
        row = conn.execute(
            """
            SELECT fp.*, v.vendor_name, v.official_email, v.verified_domain,
                   v.trusted_contact, v.verification_status
            FROM vendor_fingerprints fp
            JOIN vendors v ON v.vendor_id = fp.vendor_id
            WHERE fp.vendor_id = ? AND fp.is_active = 1
            ORDER BY fp.version DESC
            LIMIT 1
            """,
            (vendor_id,),
        ).fetchone()
        return _row_to_dict(row)


def get_fingerprint_by_id(
    fingerprint_id: int, db_path: Optional[str | Path] = None
) -> Optional[Dict[str, Any]]:
    with get_db(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM vendor_fingerprints WHERE fingerprint_id = ?", (fingerprint_id,)
        ).fetchone()
        return _row_to_dict(row)


def list_fingerprint_history(
    vendor_id: int, db_path: Optional[str | Path] = None
) -> List[Dict[str, Any]]:
    with get_db(db_path) as conn:
        rows = conn.execute(
            """
            SELECT fp.fingerprint_id, fp.vendor_id, fp.beneficiary_name,
                   fp.account_last_four, fp.ifsc_code, fp.bank_name,
                   fp.fingerprint_hash, fp.version, fp.verified_by,
                   fp.verified_at, fp.is_active, fp.change_reason,
                   u.full_name AS verified_by_name
            FROM vendor_fingerprints fp
            LEFT JOIN users u ON u.user_id = fp.verified_by
            WHERE fp.vendor_id = ?
            ORDER BY fp.version DESC
            """,
            (vendor_id,),
        ).fetchall()
        return [dict(r) for r in rows]


def create_vendor_change_request(
    vendor_id: int,
    beneficiary_name: str,
    encrypted_account_number: str,
    account_hmac: str,
    account_last_four: str,
    ifsc_code: str,
    bank_name: str,
    reason: str,
    requested_by: int,
    db_path: Optional[str | Path] = None,
) -> int:
    with get_db(db_path) as conn:
        cur = conn.execute(
            """
            INSERT INTO vendor_change_requests (
                vendor_id, beneficiary_name, encrypted_account_number,
                account_hmac, account_last_four, ifsc_code, bank_name,
                reason, requested_by, status, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'Pending Verification', ?)
            """,
            (
                vendor_id,
                beneficiary_name.strip(),
                encrypted_account_number,
                account_hmac,
                account_last_four,
                ifsc_code.strip().upper(),
                bank_name.strip(),
                reason.strip(),
                requested_by,
                _utc_now(),
            ),
        )
        return int(cur.lastrowid)


def list_vendor_change_requests(
    status: Optional[str] = None, db_path: Optional[str | Path] = None
) -> List[Dict[str, Any]]:
    query = """
        SELECT r.change_request_id, r.vendor_id, v.vendor_name,
               r.beneficiary_name, r.account_last_four, r.ifsc_code, r.bank_name,
               r.reason, r.requested_by, req.full_name AS requested_by_name,
               r.reviewed_by, rev.full_name AS reviewed_by_name,
               r.status, r.verification_method, r.verification_notes,
               r.created_at, r.reviewed_at
        FROM vendor_change_requests r
        JOIN vendors v ON v.vendor_id = r.vendor_id
        LEFT JOIN users req ON req.user_id = r.requested_by
        LEFT JOIN users rev ON rev.user_id = r.reviewed_by
        WHERE 1 = 1
    """
    params: List[Any] = []
    if status:
        query += " AND r.status = ?"
        params.append(status)
    query += " ORDER BY r.created_at DESC"
    with get_db(db_path) as conn:
        return [dict(r) for r in conn.execute(query, tuple(params)).fetchall()]


def get_vendor_change_request(
    change_request_id: int, db_path: Optional[str | Path] = None
) -> Optional[Dict[str, Any]]:
    with get_db(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM vendor_change_requests WHERE change_request_id = ?",
            (change_request_id,),
        ).fetchone()
        return _row_to_dict(row)


def approve_vendor_change_request_tx(
    change_request_id: int,
    reviewed_by: int,
    verification_method: str,
    verification_notes: str,
    new_fingerprint_hash: str,
    db_path: Optional[str | Path] = None,
) -> int:
    """Atomically deactivate old fingerprint, insert new version, and mark request approved."""
    now = _utc_now()
    with get_db(db_path) as conn:
        req = conn.execute(
            "SELECT * FROM vendor_change_requests WHERE change_request_id = ?",
            (change_request_id,),
        ).fetchone()
        if not req:
            raise ValueError("Change request not found.")
        if req["status"] != "Pending Verification":
            raise ValueError("Change request has already been reviewed.")

        vendor_id = int(req["vendor_id"])
        row = conn.execute(
            "SELECT COALESCE(MAX(version), 0) AS max_ver FROM vendor_fingerprints WHERE vendor_id = ?",
            (vendor_id,),
        ).fetchone()
        next_version = int(row["max_ver"]) + 1

        conn.execute(
            "UPDATE vendor_fingerprints SET is_active = 0 WHERE vendor_id = ? AND is_active = 1",
            (vendor_id,),
        )
        fp_cur = conn.execute(
            """
            INSERT INTO vendor_fingerprints (
                vendor_id, beneficiary_name, encrypted_account_number,
                account_hmac, account_last_four, ifsc_code, bank_name,
                fingerprint_hash, version, verified_by, verified_at, is_active, change_reason
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
            """,
            (
                vendor_id,
                req["beneficiary_name"],
                req["encrypted_account_number"],
                req["account_hmac"],
                req["account_last_four"],
                req["ifsc_code"],
                req["bank_name"],
                new_fingerprint_hash,
                next_version,
                reviewed_by,
                now,
                req["reason"] or "Verified vendor payment detail update",
            ),
        )
        conn.execute(
            """
            UPDATE vendor_change_requests
            SET status = 'Approved', reviewed_by = ?, verification_method = ?,
                verification_notes = ?, reviewed_at = ?
            WHERE change_request_id = ?
            """,
            (reviewed_by, verification_method, verification_notes, now, change_request_id),
        )
        conn.execute(
            "UPDATE vendors SET verification_status = 'Verified', updated_at = ? WHERE vendor_id = ?",
            (now, vendor_id),
        )
        return int(fp_cur.lastrowid)


def reject_vendor_change_request_tx(
    change_request_id: int,
    reviewed_by: int,
    verification_notes: str,
    db_path: Optional[str | Path] = None,
) -> None:
    with get_db(db_path) as conn:
        conn.execute(
            """
            UPDATE vendor_change_requests
            SET status = 'Rejected', reviewed_by = ?, verification_notes = ?, reviewed_at = ?
            WHERE change_request_id = ? AND status = 'Pending Verification'
            """,
            (reviewed_by, verification_notes, _utc_now(), change_request_id),
        )


# ---------------------------------------------------------------------------
# Threads, Messages, Extracted Details, Analyses, Indicators
# ---------------------------------------------------------------------------


def find_recent_analysis_by_hash(
    input_hash: str,
    workspace_id: str = "main",
    db_path: Optional[str | Path] = None,
) -> Optional[Dict[str, Any]]:
    with get_db(db_path) as conn:
        row = conn.execute(
            """
            SELECT * FROM analyses
            WHERE input_hash = ? AND workspace_id = ?
            ORDER BY created_at DESC
            LIMIT 1
            """,
            (input_hash, workspace_id),
        ).fetchone()
        return _row_to_dict(row)


def save_full_analysis_tx(
    thread_data: Dict[str, Any],
    messages_data: List[Dict[str, Any]],
    analysis_data: Dict[str, Any],
    indicators_data: List[Dict[str, Any]],
    initial_verification_status: Optional[str] = None,
    db_path: Optional[str | Path] = None,
) -> int:
    """Persist thread, parsed messages, extracted details, analysis, indicators, and optional verification request atomically."""
    now = _utc_now()
    with get_db(db_path) as conn:
        t_cur = conn.execute(
            """
            INSERT INTO email_threads (vendor_id, subject, uploaded_by, source_type, is_demo, workspace_id, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                thread_data.get("vendor_id"),
                thread_data.get("subject", "(No Subject)"),
                thread_data.get("uploaded_by"),
                thread_data.get("source_type", "paste"),
                int(thread_data.get("is_demo", False)),
                thread_data.get("workspace_id", "main"),
                now,
            ),
        )
        thread_id = int(t_cur.lastrowid)

        seq_to_msg_id: Dict[int, int] = {}
        for msg in messages_data:
            m_cur = conn.execute(
                """
                INSERT INTO email_messages (
                    thread_id, original_message_id, sender_email, sender_display_name,
                    recipient_email, reply_to, subject, encrypted_body, masked_body,
                    sent_at, sequence_number, is_quoted, order_uncertain
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    thread_id,
                    msg.get("original_message_id"),
                    msg.get("sender_email", ""),
                    msg.get("sender_display_name", ""),
                    msg.get("recipient_email", ""),
                    msg.get("reply_to", ""),
                    msg.get("subject", ""),
                    msg.get("encrypted_body"),
                    msg.get("masked_body", ""),
                    msg.get("sent_at"),
                    int(msg.get("sequence_number", 1)),
                    int(msg.get("is_quoted", False)),
                    int(msg.get("order_uncertain", False)),
                ),
            )
            msg_id = int(m_cur.lastrowid)
            seq_to_msg_id[int(msg.get("sequence_number", 1))] = msg_id

            ext = msg.get("extracted_details")
            if ext:
                conn.execute(
                    """
                    INSERT INTO extracted_payment_details (
                        message_id, beneficiary_name, account_hmac, account_last_four,
                        is_account_masked, ifsc_code, bank_name, payment_amount_minor_units,
                        currency, invoice_number, due_date, extraction_status,
                        payment_instruction, is_redirection_intent, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        msg_id,
                        ext.get("beneficiary_name"),
                        ext.get("account_hmac"),
                        ext.get("account_last_four"),
                        int(ext.get("is_account_masked", False)),
                        ext.get("ifsc_code"),
                        ext.get("bank_name"),
                        ext.get("payment_amount_minor_units"),
                        ext.get("currency"),
                        ext.get("invoice_number"),
                        ext.get("due_date"),
                        ext.get("extraction_status", "missing"),
                        ext.get("payment_instruction"),
                        int(ext.get("is_redirection_intent", False)),
                        now,
                    ),
                )

        a_cur = conn.execute(
            """
            INSERT INTO analyses (
                thread_id, vendor_id, fingerprint_id, analyzed_by,
                risk_score, risk_category, payment_amount_minor_units, currency,
                invoice_number, verification_required, verification_reasons,
                recommendation, supplementary_warnings, comparison_snapshot,
                ml_signal_json, processing_time_ms, algorithm_version,
                input_hash, privacy_mode, is_demo, workspace_id, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                thread_id,
                analysis_data.get("vendor_id"),
                analysis_data.get("fingerprint_id"),
                analysis_data.get("analyzed_by"),
                int(analysis_data["risk_score"]),
                analysis_data["risk_category"],
                analysis_data.get("payment_amount_minor_units"),
                analysis_data.get("currency", "INR"),
                analysis_data.get("invoice_number"),
                int(analysis_data.get("verification_required", True)),
                json.dumps(analysis_data.get("verification_reasons", [])),
                analysis_data["recommendation"],
                json.dumps(analysis_data.get("supplementary_warnings", [])),
                json.dumps(analysis_data.get("comparison_snapshot", [])),
                json.dumps(analysis_data["ml_signal"]) if analysis_data.get("ml_signal") else None,
                float(analysis_data.get("processing_time_ms", 0.0)),
                analysis_data.get("algorithm_version", "1.0.0"),
                analysis_data["input_hash"],
                int(analysis_data.get("privacy_mode", False)),
                int(analysis_data.get("is_demo", False)),
                analysis_data.get("workspace_id", "main"),
                analysis_data.get("created_at") or now,
            ),
        )
        analysis_id = int(a_cur.lastrowid)

        for ind in indicators_data:
            msg_seq = ind.get("message_sequence")
            msg_id = seq_to_msg_id.get(msg_seq) if msg_seq is not None else None
            conn.execute(
                """
                INSERT INTO risk_indicators (
                    analysis_id, message_id, indicator_type, explanation,
                    masked_evidence, score_contribution, is_supplementary
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    analysis_id,
                    msg_id,
                    ind["indicator_type"],
                    ind["explanation"],
                    ind.get("masked_evidence", ""),
                    int(ind.get("score_contribution", 0)),
                    int(ind.get("is_supplementary", False)),
                ),
            )

        if initial_verification_status:
            conn.execute(
                """
                INSERT INTO verification_requests (
                    analysis_id, requested_by, status, checklist_json, created_at
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (
                    analysis_id,
                    analysis_data.get("analyzed_by"),
                    initial_verification_status,
                    json.dumps(
                        {
                            "review_original_invoice": False,
                            "compare_verified_vendor": False,
                            "contact_trusted_channel": False,
                            "record_evidence": False,
                            "obtain_approval": False,
                        }
                    ),
                    now,
                ),
            )

        return analysis_id


def get_analysis_detail(
    analysis_id: int, db_path: Optional[str | Path] = None
) -> Optional[Dict[str, Any]]:
    with get_db(db_path) as conn:
        row = conn.execute(
            """
            SELECT a.*,
                   t.subject AS thread_subject,
                   t.source_type,
                   v.vendor_name,
                   v.official_email AS vendor_official_email,
                   v.verified_domain AS vendor_verified_domain,
                   v.trusted_contact AS vendor_trusted_contact,
                   v.verification_status AS vendor_verification_status,
                   fp.version AS fingerprint_version,
                   fp.account_last_four AS fp_account_last_four,
                   fp.ifsc_code AS fp_ifsc_code,
                   fp.beneficiary_name AS fp_beneficiary_name,
                   u.full_name AS analyzed_by_name,
                   vr.verification_id,
                   vr.status AS verification_status,
                   vr.verification_method,
                   vr.verification_notes,
                   vr.independently_verified,
                   vr.fraud_prevented_evidence,
                   vr.checklist_json,
                   vr.reviewed_at,
                   rev.full_name AS reviewed_by_name
            FROM analyses a
            JOIN email_threads t ON t.thread_id = a.thread_id
            LEFT JOIN vendors v ON v.vendor_id = a.vendor_id
            LEFT JOIN vendor_fingerprints fp ON fp.fingerprint_id = a.fingerprint_id
            LEFT JOIN users u ON u.user_id = a.analyzed_by
            LEFT JOIN verification_requests vr ON vr.verification_id = (
                SELECT MAX(vr2.verification_id) FROM verification_requests vr2
                WHERE vr2.analysis_id = a.analysis_id
            )
            LEFT JOIN users rev ON rev.user_id = vr.reviewed_by
            WHERE a.analysis_id = ?
            """,
            (analysis_id,),
        ).fetchone()
        if not row:
            return None
        data = dict(row)
        data["verification_reasons"] = json.loads(data.get("verification_reasons") or "[]")
        data["supplementary_warnings"] = json.loads(data.get("supplementary_warnings") or "[]")
        data["comparison_snapshot"] = json.loads(data.get("comparison_snapshot") or "[]")
        data["ml_signal"] = json.loads(data["ml_signal_json"]) if data.get("ml_signal_json") else None
        data["checklist"] = json.loads(data.get("checklist_json") or "{}")

        inds = conn.execute(
            """
            SELECT ri.*, m.sequence_number
            FROM risk_indicators ri
            LEFT JOIN email_messages m ON m.message_id = ri.message_id
            WHERE ri.analysis_id = ?
            ORDER BY ri.is_supplementary ASC, ri.score_contribution DESC, ri.indicator_id ASC
            """,
            (analysis_id,),
        ).fetchall()
        data["indicators"] = [dict(r) for r in inds]

        msgs = conn.execute(
            """
            SELECT m.*,
                   e.beneficiary_name, e.account_last_four, e.is_account_masked,
                   e.ifsc_code, e.bank_name, e.payment_amount_minor_units,
                   e.currency, e.invoice_number, e.due_date, e.extraction_status,
                   e.payment_instruction, e.is_redirection_intent
            FROM email_messages m
            LEFT JOIN extracted_payment_details e ON e.message_id = m.message_id
            WHERE m.thread_id = ?
            ORDER BY m.sequence_number ASC
            """,
            (data["thread_id"],),
        ).fetchall()
        data["messages"] = [dict(r) for r in msgs]
        return data


def list_analyses(
    workspace_id: Optional[str] = "main",
    include_demo: bool = True,
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    risk_category: Optional[str] = None,
    vendor_id: Optional[int] = None,
    verification_status: Optional[str] = None,
    search: str = "",
    db_path: Optional[str | Path] = None,
) -> List[Dict[str, Any]]:
    query = """
        SELECT a.analysis_id, a.thread_id, a.vendor_id, a.risk_score, a.risk_category,
               a.payment_amount_minor_units, a.currency, a.invoice_number,
               a.verification_required, a.processing_time_ms, a.is_demo,
               a.workspace_id, a.created_at, a.privacy_mode,
               t.subject AS thread_subject,
               t.source_type,
               COALESCE(v.vendor_name, 'Unknown Vendor') AS vendor_name,
               COALESCE(u.full_name, 'System') AS analyzed_by_name,
               COALESCE(vr.status, 'Not Requested') AS verification_status,
               vr.verification_id,
               COALESCE(vr.fraud_prevented_evidence, 0) AS fraud_prevented_evidence
        FROM analyses a
        JOIN email_threads t ON t.thread_id = a.thread_id
        LEFT JOIN vendors v ON v.vendor_id = a.vendor_id
        LEFT JOIN users u ON u.user_id = a.analyzed_by
        LEFT JOIN verification_requests vr ON vr.verification_id = (
            SELECT MAX(vr2.verification_id) FROM verification_requests vr2
            WHERE vr2.analysis_id = a.analysis_id
        )
        WHERE 1 = 1
    """
    params: List[Any] = []
    if workspace_id is not None:
        query += " AND a.workspace_id = ?"
        params.append(workspace_id)
    if not include_demo:
        query += " AND a.is_demo = 0"
    if date_from:
        query += " AND substr(a.created_at, 1, 10) >= ?"
        params.append(date_from)
    if date_to:
        query += " AND substr(a.created_at, 1, 10) <= ?"
        params.append(date_to)
    if risk_category and risk_category != "All":
        query += " AND a.risk_category = ?"
        params.append(risk_category)
    if vendor_id is not None:
        query += " AND a.vendor_id = ?"
        params.append(vendor_id)
    if verification_status and verification_status != "All":
        query += " AND COALESCE(vr.status, 'Not Requested') = ?"
        params.append(verification_status)
    if search.strip():
        like = f"%{search.strip()}%"
        query += " AND (t.subject LIKE ? OR COALESCE(v.vendor_name, '') LIKE ? OR COALESCE(a.invoice_number, '') LIKE ? OR CAST(a.analysis_id AS TEXT) LIKE ?)"
        params.extend([like, like, like, like])
    query += " ORDER BY a.created_at DESC, a.analysis_id DESC"
    with get_db(db_path) as conn:
        return [dict(r) for r in conn.execute(query, tuple(params)).fetchall()]


def list_indicator_frequencies(
    workspace_id: Optional[str] = "main",
    db_path: Optional[str | Path] = None,
) -> List[Dict[str, Any]]:
    query = """
        SELECT ri.indicator_type, COUNT(*) AS count, SUM(ri.score_contribution) AS total_weight
        FROM risk_indicators ri
        JOIN analyses a ON a.analysis_id = ri.analysis_id
        WHERE ri.is_supplementary = 0 AND ri.score_contribution > 0
    """
    params: List[Any] = []
    if workspace_id is not None:
        query += " AND a.workspace_id = ?"
        params.append(workspace_id)
    query += " GROUP BY ri.indicator_type ORDER BY count DESC"
    with get_db(db_path) as conn:
        return [dict(r) for r in conn.execute(query, tuple(params)).fetchall()]


# ---------------------------------------------------------------------------
# Verification Requests
# ---------------------------------------------------------------------------


def create_verification_request(
    analysis_id: int,
    requested_by: int,
    status: str = "Verification Required",
    assigned_to: Optional[int] = None,
    notes: str = "",
    db_path: Optional[str | Path] = None,
) -> int:
    with get_db(db_path) as conn:
        existing = conn.execute(
            """
            SELECT verification_id FROM verification_requests
            WHERE analysis_id = ? AND status IN ('Pending Review', 'Verification Required', 'Under Investigation')
            """,
            (analysis_id,),
        ).fetchone()
        if existing:
            return int(existing["verification_id"])
        cur = conn.execute(
            """
            INSERT INTO verification_requests (
                analysis_id, requested_by, assigned_to, status,
                verification_notes, checklist_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                analysis_id,
                requested_by,
                assigned_to,
                status,
                notes.strip(),
                json.dumps(
                    {
                        "review_original_invoice": False,
                        "compare_verified_vendor": False,
                        "contact_trusted_channel": False,
                        "record_evidence": False,
                        "obtain_approval": False,
                    }
                ),
                _utc_now(),
            ),
        )
        return int(cur.lastrowid)


def list_verification_requests(
    status: Optional[str] = None,
    workspace_id: Optional[str] = "main",
    db_path: Optional[str | Path] = None,
) -> List[Dict[str, Any]]:
    query = """
        SELECT vr.*,
               a.risk_score, a.risk_category, a.payment_amount_minor_units,
               a.currency, a.invoice_number, a.created_at AS analysis_created_at,
               t.subject AS thread_subject,
               COALESCE(v.vendor_name, 'Unknown Vendor') AS vendor_name,
               v.trusted_contact AS vendor_trusted_contact,
               req.full_name AS requested_by_name,
               rev.full_name AS reviewed_by_name
        FROM verification_requests vr
        JOIN analyses a ON a.analysis_id = vr.analysis_id
        JOIN email_threads t ON t.thread_id = a.thread_id
        LEFT JOIN vendors v ON v.vendor_id = a.vendor_id
        LEFT JOIN users req ON req.user_id = vr.requested_by
        LEFT JOIN users rev ON rev.user_id = vr.reviewed_by
        WHERE 1 = 1
    """
    params: List[Any] = []
    if workspace_id is not None:
        query += " AND a.workspace_id = ?"
        params.append(workspace_id)
    if status and status != "All":
        query += " AND vr.status = ?"
        params.append(status)
    query += " ORDER BY vr.created_at DESC, vr.verification_id DESC"
    with get_db(db_path) as conn:
        rows = conn.execute(query, tuple(params)).fetchall()
        results = []
        for r in rows:
            d = dict(r)
            d["checklist"] = json.loads(d.get("checklist_json") or "{}")
            results.append(d)
        return results


def update_verification_request(
    verification_id: int,
    status: str,
    verification_method: str,
    verification_notes: str,
    independently_verified: bool,
    fraud_prevented_evidence: bool,
    checklist: Dict[str, bool],
    reviewed_by: int,
    db_path: Optional[str | Path] = None,
) -> None:
    with get_db(db_path) as conn:
        conn.execute(
            """
            UPDATE verification_requests
            SET status = ?, verification_method = ?, verification_notes = ?,
                independently_verified = ?, fraud_prevented_evidence = ?,
                checklist_json = ?, reviewed_by = ?, reviewed_at = ?
            WHERE verification_id = ?
            """,
            (
                status,
                verification_method.strip(),
                verification_notes.strip(),
                int(independently_verified),
                int(fraud_prevented_evidence),
                json.dumps(checklist),
                reviewed_by,
                _utc_now(),
                verification_id,
            ),
        )


def get_verification_request(
    verification_id: int, db_path: Optional[str | Path] = None
) -> Optional[Dict[str, Any]]:
    with get_db(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM verification_requests WHERE verification_id = ?", (verification_id,)
        ).fetchone()
        return _row_to_dict(row)


# ---------------------------------------------------------------------------
# Audit Logs & Settings & Workspace Isolation
# ---------------------------------------------------------------------------


def list_audit_logs(
    action: Optional[str] = None,
    resource_type: Optional[str] = None,
    search: str = "",
    limit: int = 500,
    db_path: Optional[str | Path] = None,
) -> List[Dict[str, Any]]:
    query = """
        SELECT al.*, COALESCE(u.full_name, 'System / Unauthenticated') AS user_name,
               u.role AS user_role
        FROM audit_logs al
        LEFT JOIN users u ON u.user_id = al.user_id
        WHERE 1 = 1
    """
    params: List[Any] = []
    if action and action != "All":
        query += " AND al.action = ?"
        params.append(action)
    if resource_type and resource_type != "All":
        query += " AND al.resource_type = ?"
        params.append(resource_type)
    if search.strip():
        like = f"%{search.strip()}%"
        query += " AND (al.sanitized_description LIKE ? OR al.action LIKE ? OR COALESCE(u.full_name, '') LIKE ?)"
        params.extend([like, like, like])
    query += " ORDER BY al.audit_id DESC LIMIT ?"
    params.append(limit)
    with get_db(db_path) as conn:
        return [dict(r) for r in conn.execute(query, tuple(params)).fetchall()]


def get_all_settings(db_path: Optional[str | Path] = None) -> Dict[str, str]:
    with get_db(db_path) as conn:
        rows = conn.execute("SELECT setting_key, setting_value FROM application_settings").fetchall()
        return {r["setting_key"]: r["setting_value"] for r in rows}


def update_setting(key: str, value: str, db_path: Optional[str | Path] = None) -> None:
    with get_db(db_path) as conn:
        conn.execute(
            """
            INSERT INTO application_settings (setting_key, setting_value, updated_at)
            VALUES (?, ?, ?)
            ON CONFLICT(setting_key) DO UPDATE SET setting_value = excluded.setting_value, updated_at = excluded.updated_at
            """,
            (key, str(value), _utc_now()),
        )


def reset_demo_workspace(workspace_id: str, db_path: Optional[str | Path] = None) -> int:
    """Delete analyses and threads scoped ONLY to a demo workspace (never touches 'main')."""
    if not workspace_id or workspace_id == "main":
        raise ValueError("Refusing to reset the main workspace.")
    with get_db(db_path) as conn:
        cur = conn.execute(
            "DELETE FROM email_threads WHERE workspace_id = ? AND is_demo = 1",
            (workspace_id,),
        )
        return int(cur.rowcount)


def purge_old_analyses(days: int, db_path: Optional[str | Path] = None) -> int:
    """Authorized retention purge of email threads older than N days."""
    if days < 1:
        raise ValueError("Retention days must be at least 1.")
    with get_db(db_path) as conn:
        cur = conn.execute(
            """
            DELETE FROM email_threads
            WHERE datetime(created_at) < datetime('now', ?)
            """,
            (f"-{days} days",),
        )
        return int(cur.rowcount)
