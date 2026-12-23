"""Sender identity, domain similarity, and Reply-To analysis module.

Note: Uploaded email headers (SPF/DKIM/DMARC) are treated strictly as
unverified because they can be forged or modified outside trusted mail relays.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional

from rapidfuzz import fuzz

from utils.validators import normalize_domain


@dataclass
class SenderAnalysisResult:
    """Explainable outcome of sender identity verification."""

    sender_email: str = ""
    sender_domain: str = ""
    verified_domain: str = ""
    display_name: str = ""
    reply_to: str = ""
    reply_to_domain: str = ""
    domain_status: str = "unknown"  # match | mismatch | lookalike | unknown
    domain_mismatch: bool = False
    is_lookalike: bool = False
    similarity_score: float = 0.0
    reply_to_mismatch: bool = False
    display_name_inconsistency: bool = False
    auth_status: str = "Authentication unknown"
    auth_note: str = (
        "SPF/DKIM/DMARC cannot be independently validated from pasted text or uploaded email headers."
    )
    warnings: List[str] = field(default_factory=list)
    evidence: str = ""


def _looks_like_typosquat(sender_domain: str, verified_domain: str) -> tuple[bool, float]:
    """Detect look-alike domains using normalized edit similarity and homoglyph checks."""
    if not sender_domain or not verified_domain or sender_domain == verified_domain:
        return False, 100.0 if sender_domain == verified_domain and sender_domain else 0.0

    # Normalize common visual substitutions (0->o, 1->l/i, rn->m)
    def _fold(d: str) -> str:
        return d.replace("0", "o").replace("1", "l").replace("rn", "m")

    raw_sim = float(fuzz.ratio(sender_domain, verified_domain))
    folded_sim = float(fuzz.ratio(_fold(sender_domain), _fold(verified_domain)))
    best_sim = max(raw_sim, folded_sim)

    # Check if vendor base name appears inside an alternate domain (e.g. narmadapack-pay.example)
    v_base = verified_domain.split(".")[0]
    s_base = sender_domain.split(".")[0]
    contains_base = len(v_base) >= 4 and v_base in s_base and sender_domain != verified_domain

    is_lookalike = best_sim >= 70.0 or contains_base
    return is_lookalike, round(best_sim, 1)


def analyze_sender(
    sender_email: str,
    verified_domain: Optional[str],
    display_name: str = "",
    reply_to: str = "",
    vendor_name: Optional[str] = None,
    auth_results_header: str = "",
) -> SenderAnalysisResult:
    """Analyze sender address, domain similarity, Reply-To mismatch, and display name."""
    s_email = (sender_email or "").strip().lower()
    s_domain = normalize_domain(s_email)
    v_domain = normalize_domain(verified_domain) if verified_domain else ""
    r_email = (reply_to or "").strip().lower()
    r_domain = normalize_domain(r_email) if r_email else ""

    result = SenderAnalysisResult(
        sender_email=s_email,
        sender_domain=s_domain,
        verified_domain=v_domain,
        display_name=display_name.strip(),
        reply_to=r_email,
        reply_to_domain=r_domain,
    )

    if not s_email or not s_domain:
        result.domain_status = "unknown"
        result.warnings.append("Sender email address is missing or could not be parsed.")
        result.evidence = "Sender header missing."
        return result

    # Authentication header handling (always labeled unverified)
    if auth_results_header:
        lower_hdr = auth_results_header.lower()
        if "fail" in lower_hdr or "softfail" in lower_hdr:
            result.auth_status = "Unverified header reports failure"
            result.warnings.append(
                "Uploaded Authentication-Results header reports a failure (header itself is unverified)."
            )
        else:
            result.auth_status = "Authentication unknown (unverified header present)"
        result.auth_note = (
            "Uploaded Authentication-Results header detected, but headers from uploaded/pasted "
            "emails cannot be trusted without a verified mail relay."
        )

    # Compare against verified vendor domain
    if not v_domain:
        result.domain_status = "unknown"
        result.warnings.append(
            f"Vendor domain is unverified. Sender '{s_email}' cannot be automatically trusted."
        )
        result.evidence = f"Unverified vendor; sender domain is '{s_domain}'."
    elif s_domain == v_domain:
        result.domain_status = "match"
        result.similarity_score = 100.0
        result.evidence = f"Sender domain '{s_domain}' matches verified vendor domain '{v_domain}'."
    else:
        is_lookalike, sim = _looks_like_typosquat(s_domain, v_domain)
        result.domain_mismatch = True
        result.is_lookalike = is_lookalike
        result.similarity_score = sim
        result.domain_status = "lookalike" if is_lookalike else "mismatch"
        if is_lookalike:
            result.warnings.append(
                f"Look-alike sender domain detected: '{s_domain}' closely resembles verified domain "
                f"'{v_domain}' (similarity {sim:.1f}%)."
            )
        else:
            result.warnings.append(
                f"Sender domain mismatch: '{s_domain}' does not match verified domain '{v_domain}'."
            )
        result.evidence = f"Sender: {s_email} | Verified domain: {v_domain} (similarity {sim:.1f}%)."

    # Reply-To mismatch check (supplementary warning)
    if r_domain and s_domain and r_domain != s_domain:
        result.reply_to_mismatch = True
        result.warnings.append(
            f"Reply-To mismatch detected: replies route to '{r_email}' instead of '{s_email}'."
        )
    elif r_domain and v_domain and r_domain != v_domain:
        result.reply_to_mismatch = True
        result.warnings.append(
            f"Reply-To domain '{r_domain}' does not match verified vendor domain '{v_domain}'."
        )

    # Display name vs email domain consistency check
    if display_name and v_domain and s_domain != v_domain and vendor_name:
        first_token = vendor_name.split()[0].lower()
        if len(first_token) >= 3 and first_token in display_name.lower():
            result.display_name_inconsistency = True
            result.warnings.append(
                f"Display name '{display_name}' references '{vendor_name}', but email originates from '{s_domain}'."
            )

    return result
