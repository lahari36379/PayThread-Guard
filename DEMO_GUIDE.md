# PayThread Guard — 3–5 Minute Hackathon Demo Guide (JNTUK ZEITGEIST’26 • CS17)

> **Tagline:** *Trust the conversation. Verify the transaction.*  
> **Core Concept:** *Do not just verify who sent the email. Verify what has changed in the conversation.*

## Pre-Demo Setup (30 seconds before presenting)
```powershell
.\.venv\Scripts\python.exe -m database.seed_data
.\.venv\Scripts\python.exe -m streamlit run app.py
```
Open `http://localhost:8501` in your browser. Ensure dark mode is active for crisp Security Operations Centre presentation.

---

## 4-Minute Presentation Script

### 0:00 – 0:45 | The Hook & Problem (Landing Page)
- Open the Landing Page highlighting **“Detect Payment Fraud Before Money Moves.”**
- Explain the real-world Business Email Compromise (BEC) scenario:
  - Vendor **ABC Suppliers** sends a genuine invoice for **₹2,00,000** to account ending `1234`.
  - Later in the *same email thread*, a compromised account asks for urgent payment to account ending `9876`.
  - Spam filters and sender authentication alone can fail because the sender domain looks legitimate (`abc.example`).

### 0:45 – 1:45 | Live Detection Engine (Hackathon Demo Lab → Guided Mode or Editable Card)
- Click **Launch Demo Workspace** (isolated synthetic session) or sign in as **Finance Analyst**.
- Open **Hackathon Demo Lab → Guided Presentation** and step through:
  1. Original message from `accounts@abc.example` (`XXXXXXXX1234`, `TEST0001234`).
  2. Hijacked reply — sender domain is *still* `abc.example`, yet bank details changed!
  3. Live 7-stage pipeline execution (measured in milliseconds, **zero external AI APIs**).
  4. **Risk Score Gauge: 80/100 (High Risk)** — Bank account `+40`, IFSC `+15`, Urgency `+10`, Instruction change `+15`, Domain `+0`.
  5. Side-by-side **Payment Fingerprint Comparison** table (Green = Match, Red = Mismatch, Amber = Missing/Uncertain).
  6. **Mandatory Independent Verification** — call via previously trusted contact number (`+91-90000-00101`), never a phone number inside the suspicious email.
- **Live Proof (No Hardcoding!):** Switch to **Scenario Cards**, edit the account number back to `000000001234` and remove the urgency line — watch the score drop live!

### 1:45 – 2:30 | Nuance & False-Positive Control
- Highlight **Legitimate Account Change** (`70/100`, High Risk — requires verification, *not* auto-labeled confirmed fraud).
- Highlight **Supplier Impersonation** (`20/100`, Low Risk — still triggers suspicious sender warning + verification override).
- Highlight **Urgent but Genuine** (`10/100`, Low Risk — urgency alone doesn't block routine verified accounts).

### 2:30 – 3:30 | SOC Dashboard, Vendors, Investigation & PDF Export
- Sign in as **Administrator** / **Payment Approver** (use the seeded demo credentials printed by `seed_data.py`).
- Show **Security Dashboard**: dynamic SQLite metrics, distinct flagged financial exposure (not falsely labeled "money saved"), risk donut, indicator frequency, vendor activity.
- Show **Verified Vendors**: encrypted storage, masked `XXXXXXXX1234` display, versioned Payment Fingerprints with separation of duties.
- Show **Investigation Centre**: 5-item verification checklist, human-in-the-loop decision.
- Download a **masked PDF report** (ReportLab) and point out formula-safe CSV exports and sanitized **Audit Logs**.

### 3:30 – 4:15 | System Evaluation & Wrap-Up
- Open **System Evaluation** and click **Run Evaluation Pipeline**.
- Show the Confusion Matrix, Precision, Recall, F1-score, and FPR on the **separate** labeled synthetic dataset (16 held-out cases).
- State the honest disclaimer: *"Evaluation performed using synthetic business email data. Results do not establish real-world fraud detection accuracy."*
