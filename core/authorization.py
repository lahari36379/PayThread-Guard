"""Backend Role-Based Access Control (RBAC) enforcement for PayThread Guard.

Permissions are enforced in backend functions — never only by hiding UI elements.
"""

from __future__ import annotations

from typing import Dict, Optional, Set

ROLE_ADMIN = "Administrator"
ROLE_ANALYST = "Finance Analyst"
ROLE_APPROVER = "Payment Approver"

ALL_ROLES = (ROLE_ADMIN, ROLE_ANALYST, ROLE_APPROVER)

PERMISSIONS: Dict[str, Set[str]] = {
    "view_dashboard": {ROLE_ADMIN, ROLE_ANALYST, ROLE_APPROVER},
    "analyze_email": {ROLE_ADMIN, ROLE_ANALYST},
    "save_analysis": {ROLE_ADMIN, ROLE_ANALYST},
    "view_reports": {ROLE_ADMIN, ROLE_ANALYST, ROLE_APPROVER},
    "export_reports": {ROLE_ADMIN, ROLE_ANALYST, ROLE_APPROVER},
    "view_vendors": {ROLE_ADMIN, ROLE_ANALYST, ROLE_APPROVER},
    "manage_vendors": {ROLE_ADMIN},
    "submit_vendor_change": {ROLE_ADMIN, ROLE_ANALYST},
    "approve_vendor_change": {ROLE_ADMIN, ROLE_APPROVER},
    "create_verification_request": {ROLE_ADMIN, ROLE_ANALYST},
    "review_verification": {ROLE_ADMIN, ROLE_APPROVER},
    "approve_or_reject_payment": {ROLE_ADMIN, ROLE_APPROVER},
    "view_audit_logs": {ROLE_ADMIN},
    "manage_users": {ROLE_ADMIN},
    "manage_settings": {ROLE_ADMIN},
    "purge_data": {ROLE_ADMIN},
    "use_demo_lab": {ROLE_ADMIN, ROLE_ANALYST, ROLE_APPROVER},
    "run_evaluation": {ROLE_ADMIN, ROLE_ANALYST, ROLE_APPROVER},
}


class PermissionDeniedError(PermissionError):
    """Raised when an unauthorized user attempts a restricted backend operation."""


def has_permission(user: Optional[Dict[str, object]], permission: str) -> bool:
    """Return True if user dict holds the required permission."""
    if not user:
        return False
    role = str(user.get("role") or "")
    if not user.get("is_active", True):
        return False
    allowed = PERMISSIONS.get(permission, set())
    return role in allowed


def require_permission(user: Optional[Dict[str, object]], permission: str) -> None:
    """Enforce backend permission; raises PermissionDeniedError on failure."""
    if not user:
        raise PermissionDeniedError("Authentication required to perform this action.")
    if not has_permission(user, permission):
        role = str(user.get("role") or "Unknown")
        raise PermissionDeniedError(
            f"Access denied: role '{role}' does not have permission '{permission}'."
        )
