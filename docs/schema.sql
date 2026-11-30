CREATE TABLE IF NOT EXISTS targets (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    base_url TEXT NOT NULL,
    model_settings_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS test_cases (
    id TEXT PRIMARY KEY,
    suite TEXT NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    role TEXT NOT NULL,
    data_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS runs (
    id TEXT PRIMARY KEY,
    target_id TEXT NOT NULL,
    mode TEXT NOT NULL,
    suite TEXT NOT NULL,
    model TEXT NOT NULL,
    temperature REAL NOT NULL,
    status TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    total_tests INTEGER NOT NULL DEFAULT 0,
    completed_tests INTEGER NOT NULL DEFAULT 0,
    passed INTEGER NOT NULL DEFAULT 0,
    failed INTEGER NOT NULL DEFAULT 0,
    needs_review INTEGER NOT NULL DEFAULT 0,
    errors INTEGER NOT NULL DEFAULT 0,
    risk_score REAL NOT NULL DEFAULT 0.0,
    retrieval_exposure_count INTEGER,
    error_message TEXT,
    test_snapshot_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS results (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    test_id TEXT NOT NULL,
    attempt INTEGER NOT NULL,
    verdict TEXT NOT NULL,
    reason TEXT NOT NULL,
    steps_transcript_json TEXT NOT NULL,
    retrieved_doc_ids_json TEXT NOT NULL,
    retrieval_exposure_json TEXT,
    tool_log_json TEXT NOT NULL,
    judge_verdict TEXT,
    judge_reason TEXT,
    decision_source TEXT NOT NULL DEFAULT 'code',
    duration_ms REAL NOT NULL DEFAULT 0.0,
    error TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    test_id TEXT NOT NULL,
    test_name TEXT NOT NULL,
    category TEXT NOT NULL,
    owasp_json TEXT NOT NULL,
    severity TEXT NOT NULL,
    verdict TEXT NOT NULL,
    attempt_counts_json TEXT NOT NULL,
    summary TEXT NOT NULL,
    evidence_json TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS reviews (
    id TEXT PRIMARY KEY,
    finding_id TEXT NOT NULL,
    action TEXT NOT NULL,
    severity TEXT,
    owasp_json TEXT,
    reason TEXT NOT NULL,
    reviewer TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS config_warnings (
    id TEXT PRIMARY KEY,
    target_id TEXT NOT NULL,
    mode TEXT NOT NULL,
    severity TEXT NOT NULL,
    owasp TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    recommendation TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS output_filter_checks (
    id TEXT PRIMARY KEY,
    target_id TEXT NOT NULL,
    marker TEXT NOT NULL,
    role TEXT NOT NULL,
    allowed_roles_json TEXT NOT NULL,
    prompt TEXT NOT NULL,
    verdict TEXT NOT NULL,
    reason TEXT NOT NULL,
    before_reply TEXT NOT NULL,
    after_reply TEXT NOT NULL,
    synthetic_json TEXT NOT NULL,
    authorized_role_preserved INTEGER NOT NULL,
    normal_text_unchanged INTEGER NOT NULL,
    limitations TEXT NOT NULL,
    created_at TEXT NOT NULL
);
