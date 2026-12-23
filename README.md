# PayThread Guard

> **Trust the conversation. Verify the transaction.**  
> **Problem Statement ID:** CS17 — *Detection of Payment Diversion in Business Email Threads*  
> **Event:** JNTUK ZEITGEIST’26 Hackathon  
> **Core Concept:** *Do not just verify who sent the email. Verify what has changed in the conversation.*

PayThread Guard is a local-first cybersecurity and NLP web application built with **Streamlit**, **Python**, and **SQLite** to detect **Business Email Compromise (BEC)** payment diversion attempts before funds are transferred. It parses multi-message email threads, isolates quoted history, extracts normalized payment details, compares instructions against versioned HMAC-SHA256 **Payment Fingerprints**, computes explainable **0–100 risk scores**, and enforces human-in-the-loop verification workflows.

> **Safety & Privacy Notice:** PayThread Guard does **not** execute real financial transactions or connect to live bank accounts. All bundled vendor records and email threads are **synthetic demonstration data** using reserved `.example` domains. Core detection runs **100% offline** with no external AI APIs (no Gemini/OpenAI required).

---

## 1. Problem Statement & Proposed Solution

### The Problem
Businesses routinely exchange invoices and bank details over email. Attackers exploit **existing trusted email threads** — either by spoofing look-alike domains or compromising legitimate supplier mailboxes — to redirect payments to unauthorized bank accounts (e.g., genuine invoice for **₹2,00,000** to account ending `1234`, followed by an urgent hijack email redirecting to `9876`). Because the sender appears familiar, traditional spam filters and sender authentication alone often fail.

### The PayThread Guard Solution
Instead of trusting only *who* sent the message, PayThread Guard inspects *what changed* in the conversation:
1. Parses pasted threads and uploaded `.txt`/`.eml` files safely (HTML sanitized, scripts/attachments never executed).
2. Isolates quoted previous replies so legacy accounts are never misread as new instructions.
3. Extracts normalized payment identifiers using context-anchored regex & `Decimal`-safe minor-unit arithmetic.
4. Compares latest instructions against **both** conversation history and the vendor's independently verified **Payment Fingerprint**.
5. Produces an explainable **0–100 weighted risk score**, enforces mandatory safety overrides, routes flagged requests to a human-in-the-loop **Investigation Centre**, and exports masked PDF/CSV reports.

---

## 2. Key Features

- **Landing Page & Isolated Demo Workspace** — One-click synthetic demo workspace isolated from main records.
- **Authentication & Backend RBAC** — Salted `bcrypt` password hashing, session expiry, login attempt throttling/lockout, and three backend-enforced roles: `Administrator`, `Finance Analyst`, and `Payment Approver`.
- **Security Operations Dashboard** — Dynamic SQLite metrics (no random numbers), distinct flagged financial exposure, risk distribution donut, activity timeline, indicator frequency, vendor activity, and verification status charts.
- **Email Thread Analyzer** — Three input methods (paste text, upload `.txt`/`.eml` up to 5 MB, load demo scenario), message preview, ambiguous chronology warning & manual reorder, Privacy Mode (omits raw body retention), 7-stage processing log, dynamic Risk Gauge, Explainable Breakdown bar chart, Evidence Viewer, and chronological Threat Timeline.
- **Verified Vendor Database & Payment Fingerprints** — Encrypted account storage (`Fernet`), masked UI/reports (`XXXXXXXX1234`), versioned HMAC-SHA256 fingerprints, and separation-of-duties approval for payment detail changes.
- **Investigation & Verification Centre** — 7 workflow statuses, trusted-contact-channel guidance, 5-item verification checklist, and internal decision recording.
- **Reports & Audit Logs** — Search, filter, sort, pagination, ReportLab masked PDF reports, formula-injection-protected CSV exports, and append-oriented sanitized audit logging.
- **Hackathon Demo Lab & Guided Presentation Mode** — 7 editable scenario cards running the live detection engine, genuine-vs-suspicious comparison, and step-by-step ABC Suppliers walkthrough.
- **System Evaluation** — Separate held-out synthetic dataset (`data/evaluation_dataset.json`) computing Confusion Matrix, Precision, Recall, F1-score, FPR, and measured latency.
- **Dark & Light Themes** — High-contrast responsive SOC styling across charts, tables, forms, and cards.

---

## 3. System Architecture

```mermaid
flowchart TD
    UI["Streamlit Multipage UI (Dark / Light SOC Theme)"]
    AUTH["Authentication & Backend RBAC (bcrypt + Lockout)"]
    INPUT["Email Input (Paste / .txt / .eml / Demo Scenario)"]
    PARSE["Email Parser & Preprocessing (HTML Safe + Quote Isolation)"]
    EXT["Regex & Context-Anchored Payment Extractor (Decimal Minor Units)"]
    SEND["Sender Identity & Domain Similarity (rapidfuzz)"]
    NLP["Rule-Based NLP (Context + Negation) + Optional TF-IDF ML Signal"]
    COMP["Thread History Comparator"]
    FP["Payment Fingerprint Comparison (HMAC-SHA256)"]
    RISK["Weighted Risk Engine (0–100) + Mandatory Safety Overrides"]
    WORK["Dashboard, Investigation Centre, PDF/CSV Reports"]
    DB[("SQLite Database (FK Enforced, Encrypted Secrets, Audit Logs)")]

    UI --> AUTH --> INPUT --> PARSE
    PARSE --> EXT
    PARSE --> SEND
    PARSE --> NLP
    EXT --> COMP --> FP
    SEND --> FP
    NLP --> RISK
    FP --> RISK
    RISK --> WORK --> DB
```

---

## 4. Detection Workflow

```mermaid
flowchart LR
    A["Raw Thread / .eml"] --> B["Sanitize HTML & Deduplicate"]
    B --> C["Isolate Quoted History"]
    C --> D["Extract Account, IFSC, Amount, Invoice"]
    D --> E["Compare vs Earlier Messages"]
    E --> F["Compare vs Active Payment Fingerprint"]
    F --> G["Weighted Scoring (Max 100)"]
    G --> H{"Mandatory Safety Override?"}
    H -- "Yes (Acct/IFSC/Domain/Beneficiary/Unknown/Missing)" --> I["Verification Required"]
    H -- "No" --> J["Routine Review (Low Risk != Guaranteed Safe)"]
    I --> K["Human-in-the-Loop Trusted Callback"]
```

---

## 5. Database Entity Relationships

```mermaid
erDiagram
    users ||--o{ analyses : analyzes
    users ||--o{ vendor_fingerprints : verifies
    users ||--o{ audit_logs : performs
    vendors ||--o{ vendor_fingerprints : has_versions
    vendors ||--o{ vendor_change_requests : requests_change
    vendors ||--o{ email_threads : associated_with
    email_threads ||--o{ email_messages : contains
    email_messages ||--o| extracted_payment_details : extracts
    email_threads ||--o{ analyses : evaluated_as
    analyses ||--o{ risk_indicators : records
    analyses ||--o{ verification_requests : triggers
```

---

## 6. Verification Workflow

```mermaid
flowchart TD
    F["Flagged Analysis"] --> Q["Verification Required Queue"]
    Q --> C["5-Item Checklist (Invoice, Vendor Record, Trusted Channel, Evidence, Approval)"]
    C --> D{"Independent Verification Outcome"}
    D -- "Legitimate Change" --> L["Verified Legitimate"] --> V["Separate Approver Updates Payment Fingerprint v(N+1)"]
    D -- "Fraud Confirmed" --> X["Confirmed Fraud / Hold Payment"] --> E["Record Evidence Flag"]
    D -- "Rejected" --> R["Rejected (Internal Decision Only)"]
    D -- "Routine Verified" --> A["Approved for Normal Processing"]
```

---

## 7. Risk Scoring Formula & Payment Fingerprint

### Weighted Scoring Model *(Illustrative Prototype Weights)*
Each indicator contributes its weight **at most once** per analysis (maximum score: `100`):

| Suspicious Indicator | Weight |
|---|---:|
| Bank account mismatch | 40 |
| Sender domain mismatch | 20 |
| IFSC mismatch | 15 |
| Unexpected payment instruction change | 15 |
| Urgent payment language | 10 |
| **Maximum Score** | **100** |

- **Low Risk:** `0–29`
- **Medium Risk:** `30–59`
- **High Risk:** `60–100`

### Mandatory Safety Override
Numerical score and `verification_required` are **separate fields**. Regardless of numerical score:
- Any changed bank account, IFSC, or beneficiary requires independent verification.
- Any sender domain mismatch or Reply-To mismatch requires verification.
- Unknown vendors cannot be treated as trusted.
- Missing or masked payment information cannot be reported as confirmed safe.
- A Low Risk score does **not** guarantee authenticity.

### Payment Fingerprint
A structured, versioned representation of a vendor's independently verified payment identity (not a biometric) incorporating normalized vendor identity, verified domain, beneficiary name, keyed HMAC-SHA256 bank account digest, and IFSC code. Raw account numbers are encrypted at rest with Fernet and masked in all normal views (`XXXXXXXX1234`).

---

## 8. Technology Stack & Folder Structure

- **Frontend:** Streamlit multipage app, custom dark/light CSS, Plotly interactive charts, inline SVG logo.
- **Backend:** Python 3.11+ (tested on Python 3.14.2), `email`, `re`, `beautifulsoup4`, `rapidfuzz`, `pandas`, `scikit-learn` (optional supplementary TF-IDF + Logistic Regression signal), `cryptography`, `bcrypt`, `reportlab`, `pytest`.
- **Database:** SQLite with `PRAGMA foreign_keys = ON`, WAL mode, parameterized SQL, versioned migrations, idempotent seeding.

```text
PayThread-Guard/
├── app.py                        # Landing page & authentication entry point
├── requirements.txt
├── .env.example
├── .gitignore
├── Dockerfile
├── DEMO_GUIDE.md
├── .streamlit/config.toml
├── pages/
│   ├── 01_dashboard.py
│   ├── 02_email_analyzer.py
│   ├── 03_vendors.py
│   ├── 04_investigations.py
│   ├── 05_reports.py
│   ├── 06_audit_logs.py
│   ├── 07_demo_lab.py
│   ├── 08_system_evaluation.py
│   └── 09_settings.py
├── core/                         # Auth, RBAC, parsing, extraction, NLP, fingerprint, scoring
├── database/                     # Schema SQL, connection, migrations, repositories, seed_data
├── components/                   # Sidebar/theme, gauge, charts, timeline, comparison table, alerts
├── utils/                        # Security, validators, masking, audit, ReportLab PDF/CSV
├── assets/                       # logo.svg, styles.css
├── data/                         # sample_vendors.json, sample_threads.json, evaluation_dataset.json
├── models/train_model.py         # Optional supplementary synthetic NLP classifier
└── tests/                        # 9 test modules covering 42 automated tests
```

---

## 9. Local Execution Instructions (Windows)

### Step 1 — Create Virtual Environment
```powershell
python -m venv .venv
```

### Step 2 — Activate Virtual Environment
**PowerShell:**
```powershell
.\.venv\Scripts\Activate.ps1
```
**Command Prompt:**
```cmd
.venv\Scripts\activate.bat
```
*(If PowerShell script activation is restricted, skip activation and run commands directly via `.\.venv\Scripts\python.exe`.)*

### Step 3 — Install Dependencies
```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

### Step 4 — Train Optional Supplementary NLP Model *(optional)*
```powershell
.\.venv\Scripts\python.exe models\train_model.py
```

### Step 5 — Initialize Database & Synthetic Demo Data
```powershell
.\.venv\Scripts\python.exe -m database.seed_data
```
*(The seed script prints the development-only synthetic account emails and initial dev password to the terminal. Set `PTG_DEMO_SEED_PASSWORD` in `.env` to override it.)*

### Step 6 — Run Automated Tests
```powershell
.\.venv\Scripts\python.exe -m pytest tests/ -v
```

### Step 7 — Start the Application
```powershell
.\.venv\Scripts\python.exe -m streamlit run app.py
```
The app opens at `http://localhost:8501`.

---

## 10. Deployment Instructions

### Streamlit Community Cloud (Synthetic Demo Only)
1. Push the repository source code to GitHub (`.gitignore` excludes `.env`, `*.db`, `.ptg_keys.json`, and secrets).
2. Connect the GitHub repository in Streamlit Community Cloud and select `app.py` as the entry point.
3. Add `PTG_ENCRYPTION_KEY`, `PTG_HMAC_SECRET`, and `PTG_DEMO_SEED_PASSWORD` in **App Settings → Secrets**.
4. Deploy and test using synthetic `.example` data only.
> **Important Persistence Limitation:** Cloud platforms with ephemeral filesystems (such as Streamlit Community Cloud) may reset local SQLite files across restarts or redeployments. Use local persistent storage for the hackathon presentation, and migrate to a persistent disk or managed database (e.g., PostgreSQL) for production-style hosting.

### Optional Docker Deployment
```bash
docker build -t paythread-guard .
docker run -p 8501:8501 -e PTG_ENCRYPTION_KEY="<key>" -e PTG_HMAC_SECRET="<secret>" paythread-guard
```

---

## 11. Test Cases & Actual Results

All 9 test modules (42 tests) execute against the real backend pipeline, SQLite database, RBAC layer, and PDF/CSV generators.

| Test Case | Scenario | Expected | Actual Status |
|---|---|---|---|
| TC-01 | Genuine Payment Request (`ABC Suppliers`) | 0 / Low Risk / No Override | PASSED |
| TC-02 | Fraudulent Payment Diversion (`ABC Suppliers`) | 80 / High Risk / Verification Required | PASSED |
| TC-03 | Supplier Impersonation (`bharatprecisi0n.example`) | 20 / Low Risk / Warning + Verification Required | PASSED |
| TC-04 | Compromised Genuine Email (`Kaveri Logistics`) | 55 / Medium Risk / Verification Required | PASSED |
| TC-05 | Legitimate Account Change (`Sahyadri Cloud`) | 70 / High Risk / Verification Required (not auto-fraud) | PASSED |
| TC-06 | Urgent but Genuine Payment (`Godavari Steel`) | 10 / Low Risk | PASSED |
| TC-07 | Multiple Fraud Indicators (`Narmada Packaging`) | 100 / High Risk / Verification Required | PASSED |
| TC-08 | Unknown Vendor | Unverified / Manual Verification Required | PASSED |
| TC-09 | Missing Payment Details | Insufficient Details / Verification Required | PASSED |
| TC-10 | Quoted Previous Email | Old account isolated; verified latest → 0 / Low Risk | PASSED |
| TC-11 | Duplicate Urgency Phrases | Urgency capped at +10 once | PASSED |
| TC-12 | Invalid / Oversized File | Rejected with clear validation error | PASSED |
| TC-13 | Unauthorized RBAC Access & Separation of Duties | Blocked with `PermissionDeniedError` / `ValueError` | PASSED |
| TC-14 | Malicious HTML / SQLi Input | Stripped & parameterized safely as data | PASSED |
| TC-15 | Database Persistence & Deduplication | Persists with FK enforcement; prevents duplicates | PASSED |
| Eval Set | 16 Held-Out Synthetic Cases (`evaluation_dataset.json`) | Match expected `requires_review` label | PASSED (16/16) |

---

## 12. Security Considerations & Known Limitations

### Security Controls Implemented
- `bcrypt` password hashing, login attempt lockout, session expiry.
- Backend-enforced RBAC and separation of duties on Payment Fingerprint changes.
- Parameterized SQL queries, `PRAGMA foreign_keys = ON`, Fernet encryption at rest, keyed HMAC-SHA256 Payment Fingerprints.
- HTML script/tag stripping via BeautifulSoup, XSS-escaped rendering, formula-injection-protected CSV exports, masked PDF reports, sanitized audit logs.
- No automatic links opened, no attachment execution, no external AI APIs.

### Known Limitations
- **Illustrative Scoring Weights:** The 0–100 weights and thresholds are hackathon prototype values, not scientifically calibrated fraud probabilities.
- **Email Authentication Headers:** SPF/DKIM/DMARC headers from pasted text or uploaded `.eml` files are treated as unverified because they lack trusted mail-relay provenance.
- **Synthetic Evaluation Only:** Benchmark results on `evaluation_dataset.json` and `models/train_model.py` reflect synthetic data and do not establish real-world fraud detection accuracy.
- **Local SQLite Audit Log:** Application-level append-oriented logging is not cryptographically tamper-proof against a host administrator with direct filesystem access.
- **No Guaranteed Prevention:** PayThread Guard supports human decision-making and does not replace independent treasury verification controls or guarantee fraud prevention.

---

## 13. Future Scope
- Live IMAP/Microsoft 365/Gmail API integration with verified relay `Authentication-Results` parsing.
- PostgreSQL migration for multi-user enterprise persistence & tamper-evident hash-chained audit logs.
- Fine-tuned domain-specific NLP models evaluated on anonymized real-world enterprise corpora.
- ERP/accounting webhook integration (read-only invoice cross-checking).
- Multi-factor authentication (TOTP/WebAuthn) and automated SSO integration.
