"""Authentication, login throttling, session expiry, and user management service."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from core.authorization import ALL_ROLES, require_permission
from database import repositories as repo
from utils.audit import log_event
from utils.security import get_env_int, hash_password, verify_password
from utils.validators import is_valid_email, validate_password_strength

MAX_LOGIN_ATTEMPTS = get_env_int("PTG_MAX_LOGIN_ATTEMPTS", 5)
LOCKOUT_SECONDS = get_env_int("PTG_LOCKOUT_SECONDS", 300)
SESSION_TIMEOUT_MINUTES = get_env_int("PTG_SESSION_TIMEOUT_MINUTES", 60)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _parse_iso(ts: Optional[str]) -> Optional[datetime]:
    if not ts:
        return None
    try:
        dt = datetime.fromisoformat(ts)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def authenticate_user(
    email: str,
    password: str,
    db_path: Optional[str | Path] = None,
) -> Tuple[Optional[Dict[str, Any]], str]:
    """Verify credentials with bcrypt, enforce throttling, and log audit events.

    Returns (sanitized_user_dict_or_None, message).
    """
    clean_email = (email or "").strip().lower()
    if not clean_email or not password:
        return None, "Please enter both email address and password."

    user = repo.get_user_by_email(clean_email, db_path=db_path)
    if not user:
        log_event(
            "LOGIN_FAILED",
            "user",
            f"Failed login attempt for unrecognized account '{clean_email}'.",
            user_id=None,
            db_path=db_path,
        )
        return None, "Invalid email address or password."

    if not user["is_active"]:
        log_event(
            "LOGIN_FAILED",
            "user",
            f"Login blocked for deactivated account '{clean_email}'.",
            user_id=user["user_id"],
            resource_id=user["user_id"],
            db_path=db_path,
        )
        return None, "This account has been deactivated. Contact your Administrator."

    now = _utc_now()
    locked_until = _parse_iso(user.get("locked_until"))
    if locked_until and locked_until > now:
        secs_left = int((locked_until - now).total_seconds())
        return None, f"Account temporarily locked due to repeated failed attempts. Retry in {secs_left}s."

    if not verify_password(password, user["password_hash"]):
        attempts = int(user.get("failed_attempts", 0)) + 1
        new_lock = None
        if attempts >= MAX_LOGIN_ATTEMPTS:
            new_lock = (now + timedelta(seconds=LOCKOUT_SECONDS)).isoformat(timespec="seconds")
            msg = (
                f"Account temporarily locked for {LOCKOUT_SECONDS // 60} minutes after "
                f"{attempts} failed login attempts."
            )
        else:
            remaining = MAX_LOGIN_ATTEMPTS - attempts
            msg = f"Invalid email address or password. ({remaining} attempt(s) remaining before lockout.)"
        repo.update_user_login_state(user["user_id"], attempts, new_lock, db_path=db_path)
        log_event(
            "LOGIN_FAILED",
            "user",
            f"Failed login attempt ({attempts}/{MAX_LOGIN_ATTEMPTS}) for '{clean_email}'.",
            user_id=user["user_id"],
            resource_id=user["user_id"],
            db_path=db_path,
        )
        return None, msg

    # Successful authentication
    now_iso = now.isoformat(timespec="seconds")
    repo.update_user_login_state(user["user_id"], 0, None, last_login=now_iso, db_path=db_path)
    log_event(
        "LOGIN_SUCCESS",
        "user",
        f"User '{user['full_name']}' ({user['role']}) logged in.",
        user_id=user["user_id"],
        resource_id=user["user_id"],
        db_path=db_path,
    )
    safe_user = {
        "user_id": user["user_id"],
        "full_name": user["full_name"],
        "email": user["email"],
        "role": user["role"],
        "is_active": bool(user["is_active"]),
        "authenticated_at": now_iso,
        "is_demo_session": False,
    }
    return safe_user, "Login successful."


def is_session_expired(user: Optional[Dict[str, Any]], timeout_minutes: Optional[int] = None) -> bool:
    """Return True if the authenticated session has exceeded its timeout."""
    if not user:
        return True
    auth_at = _parse_iso(user.get("authenticated_at"))
    if not auth_at:
        return False
    limit = timeout_minutes if timeout_minutes is not None else SESSION_TIMEOUT_MINUTES
    return (_utc_now() - auth_at) > timedelta(minutes=limit)


def logout_user(user: Optional[Dict[str, Any]], db_path: Optional[str | Path] = None) -> None:
    if user and not user.get("is_demo_session"):
        log_event(
            "LOGOUT",
            "user",
            f"User '{user.get('full_name')}' logged out.",
            user_id=user.get("user_id"),
            resource_id=user.get("user_id"),
            db_path=db_path,
        )


def admin_create_user(
    actor: Dict[str, Any],
    full_name: str,
    email: str,
    password: str,
    role: str,
    db_path: Optional[str | Path] = None,
) -> int:
    """Create a new application user (Administrator permission enforced)."""
    require_permission(actor, "manage_users")
    if not full_name.strip():
        raise ValueError("Full name is required.")
    if not is_valid_email(email):
        raise ValueError("Please provide a valid email address.")
    if role not in ALL_ROLES:
        raise ValueError(f"Invalid role '{role}'. Must be one of {ALL_ROLES}.")
    ok, msg = validate_password_strength(password)
    if not ok:
        raise ValueError(msg)
    if repo.get_user_by_email(email, db_path=db_path):
        raise ValueError(f"A user with email '{email}' already exists.")

    pw_hash = hash_password(password)
    uid = repo.create_user(full_name, email, pw_hash, role, True, db_path=db_path)
    log_event(
        "USER_CREATED",
        "user",
        f"Administrator '{actor['full_name']}' created user '{full_name}' with role '{role}'.",
        user_id=actor["user_id"],
        resource_id=uid,
        db_path=db_path,
    )
    return uid


def admin_update_user(
    actor: Dict[str, Any],
    target_user_id: int,
    role: Optional[str] = None,
    is_active: Optional[bool] = None,
    db_path: Optional[str | Path] = None,
) -> None:
    require_permission(actor, "manage_users")
    if role is not None and role not in ALL_ROLES:
        raise ValueError(f"Invalid role '{role}'.")
    if target_user_id == actor["user_id"] and is_active is False:
        raise ValueError("You cannot deactivate your own active Administrator account.")
    repo.update_user_role_or_status(target_user_id, role=role, is_active=is_active, db_path=db_path)
    log_event(
        "USER_UPDATED",
        "user",
        f"Updated user #{target_user_id} (role={role}, active={is_active}).",
        user_id=actor["user_id"],
        resource_id=target_user_id,
        db_path=db_path,
    )


def admin_list_users(actor: Dict[str, Any], db_path: Optional[str | Path] = None) -> List[Dict[str, Any]]:
    require_permission(actor, "manage_users")
    return repo.list_users(db_path=db_path)
