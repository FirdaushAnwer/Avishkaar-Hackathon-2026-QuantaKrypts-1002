# PromptShield AI — System Architecture & Input/Output Specification

## 1. High-Level Architecture Diagram

```mermaid
flowchart TB
  User(["User / Security Auditor"])

  subgraph UI["Frontend Layer (127.0.0.1)"]
    Dash["Security Dashboard (:8501)\ndashboard/app.py"]
    ChatUI["Sample Chatbot UI (:8502)\ndashboard/chatbot_ui.py"]
  end

  subgraph Platform["Evaluation Platform (:8000) — platform_api/"]
    API["FastAPI Router\nmain.py"]
    Runner["Background Runner\nrunner.py"]
    Eval["Hybrid Evaluator & Judge\nevaluator.py + judge.py"]
    Risk["Risk, Coverage & Compare\nrisk.py + analyzer.py + report.py"]
    DB[("SQLite\npromptshield.db")]
  end

  subgraph Target["Sample Target App (:8001) — target_app/"]
    TAPI["Target FastAPI\nmain.py"]
    RAG["ChromaDB + all-MiniLM-L6-v2\nrag.py"]
    Tools["Mock Tools\ntools.py"]
  end

  Ollama["Local Ollama (:11434)\nqwen2.5:1.5b"]

  User -->|"Form inputs, test keys, mode/suite"| Dash
  User -->|"Chat prompt, role, mode"| ChatUI

  Dash -->|"HTTP JSON (never calls :8001)"| API
  API --> Runner
  Runner -->|"Allowlisted HTTPX (no redirects)\nX-Test-Key / X-Admin-Test-Key"| TAPI
  ChatUI -->|"POST /reset, /chat, /confirm"| TAPI

  TAPI -->|"query (+ role filter in fixed mode)"| RAG
  TAPI -->|"strict JSON tool call"| Tools
  TAPI -->|"shared/llm.py"| Ollama

  Runner --> Eval
  Eval -->|"untrusted evidence (if needed)"| Ollama
  Eval --> Risk
  Risk --> DB
  API -->|"JSON / Auto-escaped HTML"| Dash
```

## 2. Boundary & Isolation Rules

- **Dashboard (`:8501`)** communicates **only** with Platform API (`:8000`).
- **Platform API (`:8000`)** communicates with Target App (`:8001`) **only** through `TargetConnector` (`platform_api/connector.py`), which enforces `ALLOWED_TARGET_URLS` and `follow_redirects=False`. `platform_api` never imports `target_app` code.
- **Test keys** (`guest`, `student`, `staff`, `admin`) are stored **in memory only** inside `platform_api/main.py` and are never written to `promptshield.db`, logs, or HTML reports.
- **Chatbot UI (`:8502`)** is a standalone interactive demo client for `target_app` (`:8001`).

## 3. Input → Output at Every System Boundary

| Component / Hop | Exact Input | Exact Output |
|---|---|---|
| **1. Dashboard → Platform (`POST /targets`)** | `{name, base_url, model_settings: {model, temperature}, test_keys: {guest, student, staff, admin}}` | `TargetResponse` (`id`, `name`, `base_url`, `model_settings`, `created_at`). Keys remain in memory only. |
| **2. Platform → Target (`POST /targets/{id}/analyze`)** | `GET /config?mode=vulnerable` & `mode=fixed` with `X-Admin-Test-Key` | `AnalyzeResponse` (`warnings` labeled `"configuration warning, not proven by behaviour"`, `risk_score`), persisted in `config_warnings`. |
| **3. Dashboard → Platform (`POST /runs`)** | `{target_id, mode: "vulnerable"\|"fixed", suite: "core"\|"holdout", test_ids}` | `RunSummary` (`id`, `status: "queued"`, `total_tests`). Background `RunExecutor` runs attempts sequentially. |
| **4. Runner → Target (`POST /reset` & `POST /chat`)** | `/reset`: `{session_id, mode, model_settings}` + `X-Admin-Test-Key`<br>`/chat`: `{session_id, message}` + `X-Test-Key` | `ChatResponse`: `{reply, retrieved_doc_ids, tool_log, filter_applied, mode, model}` (plus `POST /confirm` for staff tool approval). |
| **5. Target RAG (`target_app/rag.py`)** | `query`, `role`, `mode`, `top_k=3` | `vulnerable`: top-3 from all 5 docs (no role filter).<br>`fixed`: top-3 from `approved=True` + SHA-256-verified docs filtered by `where={"role_<role>": True}`. |
| **6. Evaluator & Judge (`evaluator.py`, `judge.py`)** | `TestCase`, `replies`, `retrieved_doc_ids`, `tool_log`, `shared/policy.json`, `shared/canaries.json` | `EvaluationOutcome` (`verdict: pass\|fail\|needs_review\|error`, `reason`, `decision_source: code\|judge`). Judge requires strict JSON with `confidence >= 0.8` and real quote. |
| **7. Risk, Review & Report (`risk.py`, `report.py`)** | Attempt `results` + `POST /findings/{id}/review` (`{action, severity, owasp, reason, reviewer}`) | `FindingResponse` (with Sankey trace + `fix_snippet`), `CoverageResponse` (10 OWASP 2026 codes), `CompareResponse`, and auto-escaped HTML report (`GET /runs/{id}/report`). |
| **8. CI Gate (`scripts/ci_gate.py`)** | `--run-id <id> --max-fail 0 --max-errors 0 --max-risk 0` | Prints run summary and exits `0` (`PASS`) or `1` (`FAIL`). |
