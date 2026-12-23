"""Lightweight rule-based NLP engine with context, negation handling, and optional ML signal.

Analyzes active (non-quoted) email sentences to detect:
  1. Urgent or manipulative payment pressure (with negation handling).
  2. Explicit payment instruction changes / redirection intent.
  3. Secrecy or bypass-verification social engineering phrases.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

from utils.masking import mask_account_numbers_in_text

# Split text into sentences while preserving line-level statements
_SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?])\s+|\n+")

# Urgent / manipulative payment pressure phrases
_URGENCY_PATTERNS = [
    re.compile(r"\burgent(?:ly)?\s+(?:payment|transfer|wire|remittance|request|settlement|action)\b", re.IGNORECASE),
    re.compile(r"\bimmediate(?:ly)?\s+(?:payment|transfer|wire|settlement|remittance)\b", re.IGNORECASE),
    re.compile(r"\b(?:transfer|wire|pay|remit|send|release)\b[^.]{0,50}\bimmediately\b", re.IGNORECASE),
    re.compile(r"\b(?:right\s+away|asap|within\s+(?:the\s+hour|2\s*hours|\d+\s*mins?)|same[\s\-]day\s+transfer)\b", re.IGNORECASE),
    re.compile(r"\boverdue\b[^.]{0,50}\b(?:urgent|immediately|today)\b", re.IGNORECASE),
    re.compile(r"\bconfidential\s+payment\b", re.IGNORECASE),
    re.compile(r"\bavoid\s+(?:normal\s+)?verification\b|\bbypass\s+(?:normal\s+)?(?:phone\s+)?verification\b|\bskip\s+verification\b", re.IGNORECASE),
    re.compile(r"\bdo\s+not\s+(?:call|contact|share|discuss)\b[^.]{0,50}\b(?:verify|account|payment|bank)\b", re.IGNORECASE),
]

# Explicit payment redirection / instruction change patterns
_REDIRECTION_PATTERNS = [
    re.compile(r"\bpayment\s+instructions?\s+(?:have|has)\s+(?:been\s+)?(?:changed|updated|revised)\b", re.IGNORECASE),
    re.compile(r"\b(?:updated|revised|new|changed|alternate|different)\s+(?:bank\s+)?account\b", re.IGNORECASE),
    re.compile(r"\b(?:updated|revised|new)\s+(?:payment\s+instructions?|beneficiary|ifsc(?:\s+code)?)\b", re.IGNORECASE),
    re.compile(r"\bupdate\s+(?:the\s+)?beneficiary\b", re.IGNORECASE),
    re.compile(r"\b(?:transfer|wire|remit|direct|send|pay)\b[^.]{0,55}\b(?:new|updated|revised|alternate|following\s+new)\s+(?:bank\s+)?account\b", re.IGNORECASE),
    re.compile(r"\binstead\s+of\s+(?:the\s+)?(?:old|previous|prior|earlier)\s+account\b", re.IGNORECASE),
    re.compile(r"\bifsc(?:\s+code)?\s+(?:has\s+been\s+|is\s+)?(?:changed|revised|updated)\b", re.IGNORECASE),
]

# Negation markers appearing right before a matched urgency phrase
_NEGATION_RE = re.compile(
    r"\b(?:do\s+not|don't|does\s+not|not|no|never|avoid|without)\s+(?:make\s+an?\s+|send\s+an?\s+|process\s+an?\s+|treat\s+(?:this\s+)?as\s+an?\s+)?$",
    re.IGNORECASE,
)

# Payment context check so standalone "urgent" outside payment context is ignored
_PAYMENT_CONTEXT_RE = re.compile(
    r"\b(?:pay|payment|transfer|wire|remit|remittance|invoice|account|bank|ifsc|settlement|fund|amount|inr|rs\.?|usd|₹|beneficiary|overdue)\b",
    re.IGNORECASE,
)


@dataclass
class NLPEvidence:
    indicator_kind: str  # urgency | redirection | secrecy
    phrase: str
    sentence: str


@dataclass
class NLPAnalysisResult:
    has_urgency: bool = False
    has_redirection_intent: bool = False
    has_secrecy_or_bypass: bool = False
    urgency_evidence: List[NLPEvidence] = field(default_factory=list)
    redirection_evidence: List[NLPEvidence] = field(default_factory=list)
    secrecy_evidence: List[NLPEvidence] = field(default_factory=list)
    negated_urgency_notes: List[str] = field(default_factory=list)
    ml_signal: Optional[Dict[str, object]] = None


def _is_negated(sentence: str, match_start: int) -> bool:
    prefix = sentence[max(0, match_start - 45) : match_start]
    return bool(_NEGATION_RE.search(prefix))


def analyze_message_language(active_body: str, subject: str = "") -> NLPAnalysisResult:
    """Analyze a single message's subject and active body for payment-related cues."""
    result = NLPAnalysisResult()
    combined = f"{subject}.\n{active_body}" if subject else active_body
    if not combined.strip():
        return result

    sentences = [s.strip() for s in _SENTENCE_SPLIT_RE.split(combined) if s.strip()]

    for sentence in sentences:
        has_pay_ctx = bool(_PAYMENT_CONTEXT_RE.search(sentence))
        safe_sentence = mask_account_numbers_in_text(sentence)[:280]

        # 1. Urgency & manipulative language
        if has_pay_ctx:
            for pat in _URGENCY_PATTERNS:
                m = pat.search(sentence)
                if m:
                    if _is_negated(sentence, m.start()):
                        result.negated_urgency_notes.append(safe_sentence)
                        continue
                    phrase = m.group(0)
                    result.has_urgency = True
                    result.urgency_evidence.append(
                        NLPEvidence(indicator_kind="urgency", phrase=phrase, sentence=safe_sentence)
                    )
                    if any(
                        kw in phrase.lower()
                        for kw in ("confidential", "bypass", "avoid", "skip", "do not call")
                    ):
                        result.has_secrecy_or_bypass = True
                        result.secrecy_evidence.append(
                            NLPEvidence(indicator_kind="secrecy", phrase=phrase, sentence=safe_sentence)
                        )
                    break  # One match per sentence keeps evidence concise

        # 2. Explicit redirection / instruction change intent
        for pat in _REDIRECTION_PATTERNS:
            m = pat.search(sentence)
            if m:
                if _is_negated(sentence, m.start()):
                    continue
                result.has_redirection_intent = True
                result.redirection_evidence.append(
                    NLPEvidence(
                        indicator_kind="redirection",
                        phrase=m.group(0),
                        sentence=safe_sentence,
                    )
                )
                break

    return result


# ---------------------------------------------------------------------------
# Optional Supplementary ML Classifier (TF-IDF + Logistic Regression)
# ---------------------------------------------------------------------------

_MODEL_PATH = Path(__file__).resolve().parent.parent / "models" / "nlp_classifier.joblib"
_LOADED_MODEL = None
_MODEL_LOAD_ATTEMPTED = False


def get_ml_language_signal(text: str) -> Optional[Dict[str, object]]:
    """Return supplementary ML probability signal if trained model artifact exists.

    Gracefully returns None if scikit-learn artifact is absent. Never overrides
    Payment Fingerprint mismatches or mandatory verification rules.
    """
    global _LOADED_MODEL, _MODEL_LOAD_ATTEMPTED
    if not text or not text.strip():
        return None
    if not _MODEL_LOAD_ATTEMPTED:
        _MODEL_LOAD_ATTEMPTED = True
        if _MODEL_PATH.exists():
            try:
                import joblib

                _LOADED_MODEL = joblib.load(_MODEL_PATH)
            except Exception:
                _LOADED_MODEL = None

    if _LOADED_MODEL is None:
        return None

    try:
        proba = float(_LOADED_MODEL.predict_proba([text])[0][1])
        label = "Suspicious Language Signal" if proba >= 0.5 else "Routine Language Signal"
        return {
            "label": label,
            "probability": round(proba, 3),
            "note": (
                "Supplementary signal from synthetic TF-IDF + Logistic Regression model. "
                "Does not override Payment Fingerprint mismatches or represent real-world fraud probability."
            ),
        }
    except Exception:
        return None


def reset_ml_model_cache() -> None:
    global _LOADED_MODEL, _MODEL_LOAD_ATTEMPTED
    _LOADED_MODEL = None
    _MODEL_LOAD_ATTEMPTED = False
