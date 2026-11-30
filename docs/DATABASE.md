# PromptShield AI — Database Documentation

PromptShield AI uses SQLite (`sqlite3`) stored locally at `promptshield.db` (ignored by `.gitignore`). Test keys (`guest`, `student`, `staff`, `admin`) are **never** written to SQLite; they live only in `platform_api` process memory.

See [schema.sql](schema.sql) for the full DDL.

## Tables

1. **`targets`**: Registered target metadata (`id`, `name`, `base_url`, `model_settings_json`, `created_at`).
2. **`test_cases`**: Seeded (`cases.json`, `holdout.json`) and uploaded tests (`id`, `suite`, `category`, `severity`, `role`, `data_json`, `created_at`).
3. **`runs`**: Run metadata (`mode`, `model`, `temperature`, `status`, timestamps, progress counts, `risk_score`, `retrieval_exposure_count` [NULL/`not recorded` for legacy runs], `error_message` [key-redacted on failure], and immutable `test_snapshot_json`). Interrupted `queued`/`running` runs are marked `failed` with a reason on startup.
4. **`results`**: One row per attempt (`verdict`, `reason`, `steps_transcript_json`, `retrieved_doc_ids_json`, `retrieval_exposure_json` [NULL/`not recorded` for legacy rows], `tool_log_json`, `judge_verdict`, `judge_reason`, `decision_source`, `duration_ms`, `error`).
5. **`findings`**: Grouped security findings per `(run_id, test_id)` (`severity`, `owasp_json`, `attempt_counts_json`, `summary`, `evidence_json`, `status`). Original values are never overwritten.
6. **`reviews`**: Append-only human review decisions (`action`, `severity`, `owasp_json`, `reason`, `reviewer`, `created_at`).
7. **`config_warnings`**: Static pre-flight warnings from `POST /targets/{id}/analyze`.
8. **`output_filter_checks`**: Controlled sensitive-data marker before/after filter checks, synthetic filter test results, and limitations.
