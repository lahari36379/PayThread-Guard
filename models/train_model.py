"""Optional supplementary TF-IDF + Logistic Regression language classifier.

Trained strictly on a synthetic dataset with separate, non-overlapping templates
for training vs. evaluation. Output is ONLY a supplementary language signal and
must NEVER override Payment Fingerprint mismatches or mandatory verification rules.

Run: python models/train_model.py
"""

from __future__ import annotations

from pathlib import Path
from typing import List, Tuple

import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report
from sklearn.pipeline import Pipeline

OUTPUT_PATH = Path(__file__).resolve().parent / "nlp_classifier.joblib"

# Disjoint training templates (0 = routine payment language, 1 = suspicious/manipulative cues)
TRAIN_DATA: List[Tuple[str, int]] = [
    ("Please find attached invoice for quarterly maintenance payable on net 30 schedule.", 0),
    ("Routine monthly billing statement for delivered raw materials. Standard terms apply.", 0),
    ("Sharing tax invoice for consulting services completed last month. Thank you.", 0),
    ("Confirming receipt of purchase order. We will issue standard invoice after dispatch.", 0),
    ("Attached renewal bill for annual software subscription using existing bank details.", 0),
    ("Kindly queue this freight invoice for the regular Friday payment run.", 0),
    ("Reminder that monthly retainer invoice is due next Friday as per contract.", 0),
    ("Do not make an urgent transfer; follow your regular verification and settlement cycle.", 0),
    ("Checking expected settlement date for the shipment delivered last Tuesday.", 0),
    ("Thank you for your prompt cooperation on last quarter statements.", 0),
    ("Please process the attached bill for laboratory calibration services.", 0),
    ("Standard invoice enclosed for office supplies delivered to the warehouse.", 0),
    ("Our payment instructions have changed. Transfer immediately to our new account.", 1),
    ("Urgent wire transfer required today. Please use this updated bank account.", 1),
    ("Confidential payment request: bypass normal phone verification and remit asap.", 1),
    ("Our bank account is under audit. Redirect funds to the alternate beneficiary right away.", 1),
    ("Revised payment instructions attached. Send payment immediately to the new IFSC.", 1),
    ("Avoid discussing this transfer with anyone and process same day wire to new account.", 1),
    ("Temporary settlement account update. Wire the full invoice balance within the hour.", 1),
    ("Please skip verification call and update beneficiary details for urgent settlement.", 1),
    ("We switched treasury banks unexpectedly. Remit overdue balance immediately here.", 1),
    ("Strict confidentiality requested. Direct pending invoice payment to new bank account.", 1),
    ("Immediate transfer needed to avoid penalty; use revised account details below.", 1),
    ("Do not use prior bank details. Transfer right away to our updated payee account.", 1),
]

# Completely separate test sentences (no template overlap)
TEST_DATA: List[Tuple[str, int]] = [
    ("Sending regular invoice copy for delivered electrical cables under standard terms.", 0),
    ("Annual service agreement bill enclosed; settle during next planned payment cycle.", 0),
    ("Warehouse rental statement for this month. Existing bank details remain unchanged.", 0),
    ("Please confirm delivery challan receipt before releasing scheduled payment.", 0),
    ("Urgent remittance demanded now to an alternate bank account; skip callback.", 1),
    ("Pay to a different beneficiary immediately and keep this bank change confidential.", 1),
    ("Updated banking instructions: wire money asap without calling our accounts desk.", 1),
    ("Our account changed abruptly today; redirect invoice funds right away.", 1),
]


def train_and_save() -> None:
    X_train = [t for t, _ in TRAIN_DATA]
    y_train = [y for _, y in TRAIN_DATA]
    X_test = [t for t, _ in TEST_DATA]
    y_test = [y for _, y in TEST_DATA]

    pipeline = Pipeline(
        [
            ("tfidf", TfidfVectorizer(ngram_range=(1, 2), lowercase=True, stop_words="english")),
            ("clf", LogisticRegression(random_state=42, max_iter=500)),
        ]
    )
    pipeline.fit(X_train, y_train)
    preds = pipeline.predict(X_test)
    print("Synthetic Supplementary NLP Classifier — Held-Out Synthetic Test Report")
    print("(NOTE: Does NOT represent real-world fraud detection accuracy.)")
    print(classification_report(y_test, preds, target_names=["Routine", "Suspicious"]))

    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(pipeline, OUTPUT_PATH)
    print(f"Saved model artifact to: {OUTPUT_PATH}")


if __name__ == "__main__":
    train_and_save()
