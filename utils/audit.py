"""Sanitized append-oriented audit logging helper."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from database.connection import get_db
from utils.masking import mask_account_numbers_in_text


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def log_event(
    action: str,
    resource_type: str,
    description: str,
    user_id: Optional[int] = None,
    resource_id: Optional[str | int] = None,
    db_path: Optional[str | Path] = None,
) -> int:
    """Append a sanitized audit event. Never logs full bank accounts or raw bodies."""
    safe_desc = mask_account_numbers_in_text(description)[:1000]
    res_id_str = str(resource_id) if resource_id is not None else None
    with get_db(db_path) as conn:
        cur = conn.execute(
            """
            INSERT INTO audit_logs (user_id, action, resource_type, resource_id, sanitized_description, timestamp)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (user_id, action.strip().upper(), resource_type.strip(), res_id_str, safe_desc, _utc_now()),
        )
        return int(cur.lastrowid)
