-- PayThread Guard Relational SQLite Schema (v1)
-- Foreign key enforcement is enabled per connection via PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    user_id INTEGER PRIMARY KEY AUTOINCREMENT,
    full_name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('Administrator', 'Finance Analyst', 'Payment Approver')),
    is_active INTEGER NOT NULL DEFAULT 1,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until TEXT,
    created_at TEXT NOT NULL,
    last_login TEXT
);

CREATE INDEX IF NOT EXISTS idx_users_role ON users(role);

CREATE TABLE IF NOT EXISTS vendors (
    vendor_id INTEGER PRIMARY KEY AUTOINCREMENT,
    vendor_name TEXT NOT NULL UNIQUE COLLATE NOCASE,
    official_email TEXT NOT NULL,
    verified_domain TEXT NOT NULL,
    trusted_contact TEXT NOT NULL DEFAULT '',
    verification_status TEXT NOT NULL DEFAULT 'Pending Verification'
        CHECK (verification_status IN ('Verified', 'Pending Verification', 'Suspended', 'Unverified')),
    is_active INTEGER NOT NULL DEFAULT 1,
    is_demo INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_vendors_domain ON vendors(verified_domain);
CREATE INDEX IF NOT EXISTS idx_vendors_status ON vendors(verification_status);

CREATE TABLE IF NOT EXISTS vendor_fingerprints (
    fingerprint_id INTEGER PRIMARY KEY AUTOINCREMENT,
    vendor_id INTEGER NOT NULL,
    beneficiary_name TEXT NOT NULL,
    encrypted_account_number TEXT NOT NULL,
    account_hmac TEXT NOT NULL,
    account_last_four TEXT NOT NULL,
    ifsc_code TEXT NOT NULL,
    bank_name TEXT NOT NULL DEFAULT '',
    fingerprint_hash TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    verified_by INTEGER,
    verified_at TEXT NOT NULL,
    is_active INTEGER NOT NULL DEFAULT 1,
    change_reason TEXT NOT NULL DEFAULT 'Initial Verified Baseline',
    FOREIGN KEY (vendor_id) REFERENCES vendors(vendor_id) ON DELETE RESTRICT,
    FOREIGN KEY (verified_by) REFERENCES users(user_id) ON DELETE SET NULL,
    UNIQUE (vendor_id, version)
);

CREATE INDEX IF NOT EXISTS idx_fp_vendor_active ON vendor_fingerprints(vendor_id, is_active);

CREATE TABLE IF NOT EXISTS vendor_change_requests (
    change_request_id INTEGER PRIMARY KEY AUTOINCREMENT,
    vendor_id INTEGER NOT NULL,
    beneficiary_name TEXT NOT NULL,
    encrypted_account_number TEXT NOT NULL,
    account_hmac TEXT NOT NULL,
    account_last_four TEXT NOT NULL,
    ifsc_code TEXT NOT NULL,
    bank_name TEXT NOT NULL DEFAULT '',
    reason TEXT NOT NULL DEFAULT '',
    requested_by INTEGER NOT NULL,
    reviewed_by INTEGER,
    status TEXT NOT NULL DEFAULT 'Pending Verification'
        CHECK (status IN ('Pending Verification', 'Approved', 'Rejected')),
    verification_method TEXT NOT NULL DEFAULT '',
    verification_notes TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    reviewed_at TEXT,
    FOREIGN KEY (vendor_id) REFERENCES vendors(vendor_id) ON DELETE RESTRICT,
    FOREIGN KEY (requested_by) REFERENCES users(user_id) ON DELETE RESTRICT,
    FOREIGN KEY (reviewed_by) REFERENCES users(user_id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_vcr_vendor_status ON vendor_change_requests(vendor_id, status);

CREATE TABLE IF NOT EXISTS email_threads (
    thread_id INTEGER PRIMARY KEY AUTOINCREMENT,
    vendor_id INTEGER,
    subject TEXT NOT NULL DEFAULT '(No Subject)',
    uploaded_by INTEGER,
    source_type TEXT NOT NULL DEFAULT 'paste'
        CHECK (source_type IN ('paste', 'upload_txt', 'upload_eml', 'demo', 'seed')),
    is_demo INTEGER NOT NULL DEFAULT 0,
    workspace_id TEXT NOT NULL DEFAULT 'main',
    created_at TEXT NOT NULL,
    FOREIGN KEY (vendor_id) REFERENCES vendors(vendor_id) ON DELETE SET NULL,
    FOREIGN KEY (uploaded_by) REFERENCES users(user_id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_threads_vendor ON email_threads(vendor_id);
CREATE INDEX IF NOT EXISTS idx_threads_workspace ON email_threads(workspace_id, is_demo);

CREATE TABLE IF NOT EXISTS email_messages (
    message_id INTEGER PRIMARY KEY AUTOINCREMENT,
    thread_id INTEGER NOT NULL,
    original_message_id TEXT,
    sender_email TEXT NOT NULL DEFAULT '',
    sender_display_name TEXT NOT NULL DEFAULT '',
    recipient_email TEXT NOT NULL DEFAULT '',
    reply_to TEXT NOT NULL DEFAULT '',
    subject TEXT NOT NULL DEFAULT '',
    encrypted_body TEXT,
    masked_body TEXT NOT NULL DEFAULT '',
    sent_at TEXT,
    sequence_number INTEGER NOT NULL,
    is_quoted INTEGER NOT NULL DEFAULT 0,
    order_uncertain INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY (thread_id) REFERENCES email_threads(thread_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_messages_thread_seq ON email_messages(thread_id, sequence_number);

CREATE TABLE IF NOT EXISTS extracted_payment_details (
    detail_id INTEGER PRIMARY KEY AUTOINCREMENT,
    message_id INTEGER NOT NULL,
    beneficiary_name TEXT,
    account_hmac TEXT,
    account_last_four TEXT,
    is_account_masked INTEGER NOT NULL DEFAULT 0,
    ifsc_code TEXT,
    bank_name TEXT,
    payment_amount_minor_units INTEGER,
    currency TEXT,
    invoice_number TEXT,
    due_date TEXT,
    extraction_status TEXT NOT NULL DEFAULT 'partial'
        CHECK (extraction_status IN ('complete', 'partial', 'missing', 'uncertain')),
    payment_instruction TEXT,
    is_redirection_intent INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    FOREIGN KEY (message_id) REFERENCES email_messages(message_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_epd_message ON extracted_payment_details(message_id);

CREATE TABLE IF NOT EXISTS analyses (
    analysis_id INTEGER PRIMARY KEY AUTOINCREMENT,
    thread_id INTEGER NOT NULL,
    vendor_id INTEGER,
    fingerprint_id INTEGER,
    analyzed_by INTEGER,
    risk_score INTEGER NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
    risk_category TEXT NOT NULL CHECK (risk_category IN ('Low Risk', 'Medium Risk', 'High Risk')),
    payment_amount_minor_units INTEGER,
    currency TEXT DEFAULT 'INR',
    invoice_number TEXT,
    verification_required INTEGER NOT NULL DEFAULT 1,
    verification_reasons TEXT NOT NULL DEFAULT '[]',
    recommendation TEXT NOT NULL,
    supplementary_warnings TEXT NOT NULL DEFAULT '[]',
    comparison_snapshot TEXT NOT NULL DEFAULT '[]',
    ml_signal_json TEXT,
    processing_time_ms REAL NOT NULL DEFAULT 0.0,
    algorithm_version TEXT NOT NULL DEFAULT '1.0.0',
    input_hash TEXT NOT NULL,
    privacy_mode INTEGER NOT NULL DEFAULT 0,
    is_demo INTEGER NOT NULL DEFAULT 0,
    workspace_id TEXT NOT NULL DEFAULT 'main',
    created_at TEXT NOT NULL,
    FOREIGN KEY (thread_id) REFERENCES email_threads(thread_id) ON DELETE CASCADE,
    FOREIGN KEY (vendor_id) REFERENCES vendors(vendor_id) ON DELETE SET NULL,
    FOREIGN KEY (fingerprint_id) REFERENCES vendor_fingerprints(fingerprint_id) ON DELETE SET NULL,
    FOREIGN KEY (analyzed_by) REFERENCES users(user_id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_analyses_risk ON analyses(risk_category);
CREATE INDEX IF NOT EXISTS idx_analyses_vendor ON analyses(vendor_id);
CREATE INDEX IF NOT EXISTS idx_analyses_created ON analyses(created_at);
CREATE INDEX IF NOT EXISTS idx_analyses_workspace ON analyses(workspace_id, is_demo);
CREATE INDEX IF NOT EXISTS idx_analyses_input_hash ON analyses(input_hash, workspace_id);

CREATE TABLE IF NOT EXISTS risk_indicators (
    indicator_id INTEGER PRIMARY KEY AUTOINCREMENT,
    analysis_id INTEGER NOT NULL,
    message_id INTEGER,
    indicator_type TEXT NOT NULL,
    explanation TEXT NOT NULL,
    masked_evidence TEXT NOT NULL DEFAULT '',
    score_contribution INTEGER NOT NULL DEFAULT 0,
    is_supplementary INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY (analysis_id) REFERENCES analyses(analysis_id) ON DELETE CASCADE,
    FOREIGN KEY (message_id) REFERENCES email_messages(message_id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_ri_analysis ON risk_indicators(analysis_id);

CREATE TABLE IF NOT EXISTS verification_requests (
    verification_id INTEGER PRIMARY KEY AUTOINCREMENT,
    analysis_id INTEGER NOT NULL,
    requested_by INTEGER,
    assigned_to INTEGER,
    status TEXT NOT NULL DEFAULT 'Pending Review'
        CHECK (status IN (
            'Pending Review',
            'Verification Required',
            'Under Investigation',
            'Verified Legitimate',
            'Confirmed Fraud',
            'Rejected',
            'Approved for Normal Processing'
        )),
    verification_method TEXT NOT NULL DEFAULT '',
    verification_notes TEXT NOT NULL DEFAULT '',
    checklist_json TEXT NOT NULL DEFAULT '{}',
    independently_verified INTEGER NOT NULL DEFAULT 0,
    fraud_prevented_evidence INTEGER NOT NULL DEFAULT 0,
    reviewed_by INTEGER,
    created_at TEXT NOT NULL,
    reviewed_at TEXT,
    FOREIGN KEY (analysis_id) REFERENCES analyses(analysis_id) ON DELETE CASCADE,
    FOREIGN KEY (requested_by) REFERENCES users(user_id) ON DELETE SET NULL,
    FOREIGN KEY (assigned_to) REFERENCES users(user_id) ON DELETE SET NULL,
    FOREIGN KEY (reviewed_by) REFERENCES users(user_id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_vr_analysis ON verification_requests(analysis_id);
CREATE INDEX IF NOT EXISTS idx_vr_status ON verification_requests(status);

CREATE TABLE IF NOT EXISTS audit_logs (
    audit_id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,
    action TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    resource_id TEXT,
    sanitized_description TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_logs(timestamp);
CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_logs(action);

CREATE TABLE IF NOT EXISTS application_settings (
    setting_id INTEGER PRIMARY KEY AUTOINCREMENT,
    setting_key TEXT NOT NULL UNIQUE,
    setting_value TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
