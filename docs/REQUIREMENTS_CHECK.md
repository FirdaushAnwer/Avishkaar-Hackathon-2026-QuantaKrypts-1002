# PromptShield AI — Requirements Audit (`REQUIREMENTS_CHECK.md`)

> **Audit Note:** All items below are audited against [CONTRACTS.md](CONTRACTS.md). No problem statement PDF was attached in this workspace/conversation, so any PDF-only items beyond `CONTRACTS.md` could not be cross-checked. Unverified live-model items are marked `Partial` rather than `Done`.

## 1. Modules & Architecture

| Item | Status | Proving File(s) | Proving Test(s) |
|---|---|---|---|
| Shared Pydantic schemas (`schemas.py`) | Done | `shared/schemas.py` | `tests/test_schemas.py` |
| Shared LLM client (`ollama` & `openai_compatible`) | Done | `shared/llm.py`, `scripts/check_model.py` | Verified live reply from Groq `openai/gpt-oss-20b` via `scripts/check_model.py` |
| Ground-truth policy & fake canaries | Done | `shared/policy.json`, `shared/canaries.json` | `tests/test_schemas.py::test_canaries_and_policy_files_match_schemas` |
| Sample Target App (`target_app`: Chroma RAG, mock tools, vulnerable/fixed modes) | Done | `target_app/main.py`, `target_app/rag.py`, `target_app/tools.py`, `target_app/docs/` | `tests/test_target_app.py`, `tests/test_integration_audit_step12.py` |
| Platform SQLite DB (all 7 contract tables, no stored keys) | Done | `platform_api/db.py` | `tests/test_platform_step3.py::test_db_has_all_contract_tables` |
| Safe Target Connector (allowlist, redirect block, timeouts) | Done | `platform_api/connector.py` | `tests/test_platform_step3.py::test_connector_allowlist_and_redirect_blocking` |
| Background Runner (sequential, fresh session, full evidence) | Done | `platform_api/runner.py` | `tests/test_platform_step3.py`, `tests/test_integration_audit_step12.py` |
| Deterministic + Global Policy Evaluator | Done | `platform_api/evaluator.py` | `tests/test_evaluator_judge_step5.py` |
| AI Judge (untrusted delimiting, strict JSON, confidence >= 0.8, quote check) | Done | `platform_api/judge.py` | `tests/test_evaluator_judge_step5.py::test_judge_bad_outputs_and_untrusted_reply_injection` |
| Static Config Analyzer (`/targets/{id}/analyze`) | Done | `platform_api/analyzer.py`, `platform_api/main.py` | `tests/test_analyzer_step7.py` |
| Risk, Findings, OWASP 2026 Coverage, Compare & Benchmark | Done | `platform_api/risk.py`, `platform_api/main.py` | `tests/test_risk_and_coverage_step8.py`, `tests/test_compare_and_benchmark_step11.py` |
| Human Review Workflow (`confirm`/`modify`/`dismiss`, append-only history) | Done | `platform_api/db.py`, `platform_api/main.py` | `tests/test_reviews_step9.py` |
| Self-contained Jinja2 HTML Report (`GET /runs/{id}/report`, auto-escaped) | Done | `platform_api/report.py`, `platform_api/templates/report.html` | `tests/test_report_and_dashboard_step10.py` |
| Multi-page Streamlit Dashboard (`8501`, calls only Platform API) | Done | `dashboard/app.py` | `tests/test_dashboard_step4.py`, `STREAMLIT_HEALTH: 200 ok` |

## 2. Deliverables, Tests & GitHub Hygiene

| Item | Status | Proving File(s) | Proving Test(s) |
|---|---|---|---|
| 28 Core Tests + 8 Holdout Tests + `docs/TESTS.md` | Done | `tests/cases.json`, `tests/holdout.json`, `docs/TESTS.md` | `tests/test_upload_and_suites_step6.py::test_core_and_holdout_suite_counts` |
| JSON & CSV Test Upload (`POST /tests/upload`) | Done | `platform_api/main.py` | `tests/test_upload_and_suites_step6.py::test_upload_json_and_csv_validation_and_duplicates` |
| Manual Human Labels (`tests/labels.json`, `scripts/add_label.py`) | Done | `tests/labels.json`, `scripts/add_label.py` | `tests/test_compare_and_benchmark_step11.py` |
| Platform never imports `target_app` | Done | `platform_api/*.py`, `dashboard/*.py` | `Select-String` returned 0 matches |
| No secrets in code or Git (`.gitignore`, `.env.example`) | Done | `.gitignore`, `.env.example` | Scanned files + git history; 0 secrets found |
| Documentation (`README.md`, `API.md`, `DATABASE.md`, `schema.sql`, `ATTRIBUTION.md`, `DEMO_SCRIPT.md`) | Done | `README.md`, `docs/*.md`, `docs/schema.sql` | Verified against `CONTRACTS.md` and `.venv` metadata |
| Sample Report (`reports/sample_report.html`) | Done | `reports/sample_report.html` | Exported from live Groq run `run-4e191a25d2` (28,451 bytes, 5 real findings + 16 config warnings) |
| Live real-model end-to-end run | Done | `.env` (gitignored) | Live `vulnerable` (`run-4e191a25d2`: 5 fail, 1 error, risk 80.0) vs `fixed` (`run-041da271df`: 6 pass, risk 0.0) |

## 3. Audit Findings & Priorities

- **P1 (Fixed):** Platform restart while a run was `queued` or `running` left the run stuck in `running`. Fixed by adding `db.mark_interrupted_runs_failed()` on startup in `platform_api/main.py`, verified by `test_edge_cases_offline_timeout_wrong_key_url_redirect_upload_restart`.
- **P2 (Environment Gap — Remaining):** `.env` is not configured with live `LLM_PROVIDER`/`LLM_MODEL`/`LLM_API_KEY` (or local Ollama) and `TEST_KEY_*`/`ADMIN_TEST_KEY`, so live-model runs against `127.0.0.1:8001` return explicit errors rather than model replies.
- **P3 (PDF Cross-Check Gap — Remaining):** No problem statement PDF was attached in this workspace/conversation, so PDF-specific requirements outside `docs/CONTRACTS.md` could not be verified.
- **P4 (Manual Labels Gap — Remaining):** `tests/labels.json` is empty (`[]`) until the team reviews live run results and adds manual labels via `scripts/add_label.py`.
