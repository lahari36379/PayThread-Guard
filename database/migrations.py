"""Versioned database schema initialization and migrations for PayThread Guard."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional, Tuple

from database.connection import get_db

SCHEMA_FILE = Path(__file__).resolve().parent / "schema.sql"


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


MIGRATIONS: List[Tuple[int, str, str]] = [
    (
        1,
        "initial_schema",
        "",  # Loaded from schema.sql
    ),
]


def init_db(db_path: Optional[str | Path] = None) -> int:
    """Initialize database schema and apply any pending versioned migrations.

    Returns the highest applied schema version.
    """
    schema_sql = SCHEMA_FILE.read_text(encoding="utf-8")
    with get_db(db_path) as conn:
        conn.executescript(schema_sql)
        # Re-assert foreign keys after executescript
        conn.execute("PRAGMA foreign_keys = ON;")

        cur = conn.execute("SELECT version FROM schema_migrations")
        applied = {row["version"] for row in cur.fetchall()}

        for version, name, sql in MIGRATIONS:
            if version not in applied:
                if sql.strip():
                    conn.executescript(sql)
                conn.execute(
                    "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)",
                    (version, name, _utc_now()),
                )
                applied.add(version)

        # Ensure default application settings exist (idempotent)
        defaults = {
            "max_upload_mb": "5",
            "session_timeout_minutes": "60",
            "data_retention_days": "180",
            "privacy_mode_default": "false",
            "risk_weight_account": "40",
            "risk_weight_ifsc": "15",
            "risk_weight_domain": "20",
            "risk_weight_urgency": "10",
            "risk_weight_instruction_change": "15",
            "demo_mode_notice": "All demo records are synthetic (.example domains).",
        }
        now = _utc_now()
        for key, value in defaults.items():
            conn.execute(
                """
                INSERT OR IGNORE INTO application_settings (setting_key, setting_value, updated_at)
                VALUES (?, ?, ?)
                """,
                (key, value, now),
            )

        return max(applied) if applied else 0
