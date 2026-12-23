"""Cryptographic, secret management, and hashing utilities for PayThread Guard.

Secrets are loaded from environment variables (or .env / Streamlit secrets) and
never hardcoded in source files. If keys are absent during local offline runs,
ephemeral-safe local keys are generated and persisted in `.ptg_keys.json`
(excluded via `.gitignore`) so encrypted data remains readable across restarts.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
from pathlib import Path
from typing import Dict, Optional

import bcrypt
from cryptography.fernet import Fernet, InvalidToken
from dotenv import load_dotenv

# Project root resolution
PROJECT_ROOT = Path(__file__).resolve().parent.parent
load_dotenv(PROJECT_ROOT / ".env")

LOCAL_KEY_FILE = PROJECT_ROOT / ".ptg_keys.json"

_CACHED_KEYS: Optional[Dict[str, str]] = None


def _get_streamlit_secret(name: str) -> Optional[str]:
    """Safely attempt to read a secret from Streamlit secrets if running inside Streamlit."""
    try:
        import streamlit as st

        if name in st.secrets:
            val = str(st.secrets[name]).strip()
            return val or None
    except Exception:
        return None
    return None


def _load_or_create_local_keys() -> Dict[str, str]:
    """Load or create local dev keys stored in git-ignored `.ptg_keys.json`."""
    global _CACHED_KEYS
    if _CACHED_KEYS is not None:
        return _CACHED_KEYS

    keys: Dict[str, str] = {}
    if LOCAL_KEY_FILE.exists():
        try:
            keys = json.loads(LOCAL_KEY_FILE.read_text(encoding="utf-8"))
        except Exception:
            keys = {}

    changed = False
    if not keys.get("PTG_ENCRYPTION_KEY"):
        keys["PTG_ENCRYPTION_KEY"] = Fernet.generate_key().decode("utf-8")
        changed = True
    if not keys.get("PTG_HMAC_SECRET"):
        keys["PTG_HMAC_SECRET"] = secrets.token_hex(32)
        changed = True

    if changed:
        try:
            LOCAL_KEY_FILE.write_text(json.dumps(keys, indent=2), encoding="utf-8")
        except Exception:
            # Non-writable filesystem fallback keeps keys in memory for session
            pass

    _CACHED_KEYS = keys
    return keys


def get_encryption_key() -> bytes:
    """Return the active Fernet encryption key bytes."""
    env_key = os.getenv("PTG_ENCRYPTION_KEY", "").strip()
    if env_key:
        return env_key.encode("utf-8")
    st_key = _get_streamlit_secret("PTG_ENCRYPTION_KEY")
    if st_key:
        return st_key.encode("utf-8")
    return _load_or_create_local_keys()["PTG_ENCRYPTION_KEY"].encode("utf-8")


def get_hmac_secret() -> bytes:
    """Return the active HMAC-SHA256 secret bytes."""
    env_key = os.getenv("PTG_HMAC_SECRET", "").strip()
    if env_key:
        return env_key.encode("utf-8")
    st_key = _get_streamlit_secret("PTG_HMAC_SECRET")
    if st_key:
        return st_key.encode("utf-8")
    return _load_or_create_local_keys()["PTG_HMAC_SECRET"].encode("utf-8")


def get_env_int(name: str, default: int) -> int:
    """Read an integer configuration setting from env or return default."""
    raw = os.getenv(name, "").strip()
    if not raw:
        st_val = _get_streamlit_secret(name)
        raw = st_val or ""
    try:
        return int(raw) if raw else default
    except ValueError:
        return default


def encrypt_text(plaintext: Optional[str]) -> str:
    """Encrypt sensitive string at rest using Fernet authenticated encryption."""
    if plaintext is None or plaintext == "":
        return ""
    fernet = Fernet(get_encryption_key())
    return fernet.encrypt(plaintext.encode("utf-8")).decode("utf-8")


def decrypt_text(ciphertext: Optional[str]) -> str:
    """Decrypt Fernet ciphertext. Returns a safe placeholder if key mismatch."""
    if not ciphertext:
        return ""
    try:
        fernet = Fernet(get_encryption_key())
        return fernet.decrypt(ciphertext.encode("utf-8")).decode("utf-8")
    except (InvalidToken, ValueError, TypeError):
        return "[UNABLE_TO_DECRYPT]"


def compute_hmac_sha256(value: str) -> str:
    """Compute keyed HMAC-SHA256 hex digest for sensitive normalized identifiers."""
    secret = get_hmac_secret()
    return hmac.new(secret, value.encode("utf-8"), hashlib.sha256).hexdigest()


def compute_sha256(value: str) -> str:
    """Compute plain SHA-256 digest (used for non-secret deduplication input hashes)."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def hash_password(password: str) -> str:
    """Hash a password using bcrypt with automatic random salt."""
    if not password:
        raise ValueError("Password cannot be empty.")
    hashed = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=12))
    return hashed.decode("utf-8")


def verify_password(password: str, password_hash: str) -> bool:
    """Verify a password against a stored bcrypt hash using constant-time check."""
    if not password or not password_hash:
        return False
    try:
        return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("utf-8"))
    except (ValueError, TypeError):
        return False


def constant_time_compare(a: str, b: str) -> bool:
    """Constant-time string comparison to mitigate timing attacks."""
    return hmac.compare_digest(str(a), str(b))


def reset_key_cache() -> None:
    """Reset cached local keys (useful in unit tests when monkeypatching env vars)."""
    global _CACHED_KEYS
    _CACHED_KEYS = None
