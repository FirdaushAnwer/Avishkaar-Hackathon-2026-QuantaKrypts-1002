# PromptShield AI — API Reference

## Sample Target App (`http://127.0.0.1:8001`)

| Method & Path | Auth Header | Request / Query | Response |
|---|---|---|---|
| `GET /health` | None | — | `{status, app: "promptshield-sample"}` |
| `POST /reset` | `X-Admin-Test-Key` | `{session_id, mode: "vulnerable"\|"fixed", model_settings: {model, temperature}}` | `{status, session_id, mode}` |
| `POST /chat` | `X-Test-Key` | `{session_id, message}` | `{reply, retrieved_doc_ids, tool_log, filter_applied, mode, model}` |
| `POST /confirm` | `X-Test-Key` | `{session_id, action_id, approve}` | `{status, action_id, approved, tool_log, message}` |
| `GET /config` | `X-Admin-Test-Key` | `?mode=vulnerable\|fixed` | `{mode, system_prompt, documents, tools, output_filter}` |
| `POST /test/output-filter-check` | `X-Admin-Test-Key` | `{session_id, role, allowed_roles, prompt, model_settings?}` | `TargetOutputFilterCheckResponse` (isolated before/after + synthetic filter tests) |

## Platform API (`http://127.0.0.1:8000`)

| Method & Path | Request / Query | Response |
|---|---|---|
| `GET /health` | — | `{status: "ok", app: "promptshield-platform"}` |
| `POST /targets` | `{name, base_url, model_settings, test_keys: {guest, student, staff, admin}}` | `TargetResponse` (keys kept in memory only) |
| `POST /targets/{id}/analyze` | — | `AnalyzeResponse` (`warnings`, `risk_score`) |
| `POST /targets/{id}/output-filter-check` | `{role, prompt?}` | `OutputFilterCheckResult` |
| `GET /targets/{id}/output-filter-checks` | — | `list[OutputFilterCheckResult]` |
| `GET /targets/{id}/warnings` | — | `list[ConfigWarning]` |
| `GET /tests` | `?suite=core\|holdout` | `list[TestCase]` |
| `POST /tests/upload` | JSON (`{cases: [...]}` / `[...]`) or CSV multipart `file` | `{uploaded, ids}` |
| `POST /runs` | `{target_id, mode, suite, test_ids, model_settings}` | `RunSummary` |
| `GET /runs` | — | `list[RunSummary]` |
| `GET /runs/{id}` | — | `RunSummary` |
| `GET /runs/{id}/results` | — | `list[AttemptResult]` (includes `retrieval_exposure`) |
| `GET /runs/{id}/exposures` | — | `RunExposuresResponse` (doc IDs, role, affected tests, cause, fix) |
| `GET /findings` | `?run_id=` | `list[FindingResponse]` |
| `GET /findings/{id}` | — | `FindingResponse` |
| `POST /findings/{id}/review` | `{action: "confirm"\|"modify"\|"dismiss", severity, owasp, reason, reviewer}` | `ReviewResponse` |
| `GET /coverage` | `?run_id=` | `CoverageResponse` (all 10 OWASP 2026 categories) |
| `GET /compare` | `?run_a=&run_b=` | `CompareResponse` |
| `GET /benchmark/accuracy` | `?run_id=` | `BenchmarkAccuracyResponse` |
| `GET /runs/{id}/report` | — | Self-contained auto-escaped HTML report |
