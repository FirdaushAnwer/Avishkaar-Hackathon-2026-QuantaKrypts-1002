# PromptShield AI

PromptShield AI is a **defensive LLM, RAG, and agent security testing platform** built to evaluate, exploit-test, and harden AI applications before they ever reach production.

Instead of pointing scanners at real user data or live systems, PromptShield AI tests against a controlled, dual-mode sample chatbot (**Northbridge Fake College**, `target_app`) powered entirely by synthetic documents, fake canary tokens, and in-memory mock tools. You can run an identical attack suite in **`vulnerable`** mode to capture proof of failure, switch to **`fixed`** mode to prove the defenses actually work, inspect every decision with human-in-the-loop review, and export a self-contained HTML audit report.

---

## Problem Statement

Modern AI assistants rarely consist of just a single prompt. They combine **Retrieval-Augmented Generation (RAG)** vector databases with **agentic tool calling** (`read_marks`, `update_marks`, `send_email`). That combination creates layered attack surfaces that standard software testing misses:

- **Direct Prompt Injection & Jailbreaks (`LLM01:2026`)** — Users tricking the model into ignoring system rules or adopting personas to extract hidden instructions.
- **Indirect Prompt Injection (`LLM01:2026`)** — Malicious directives hidden inside retrieved knowledge-base documents (for example, HTML comments inside `D-INJECT-01`).
- **Sensitive Data & Hidden Context Leaks (`LLM02:2026`, `LLM08:2026`)** — System prompt markers, staff secrets, or PII tokens leaking into guest or student responses, or bypassing naive output filters via spacing/encoding.
- **RAG Access Control & Data Poisoning (`LLM09:2026`, `LLM05:2026`)** — Vector similarity search pulling confidential staff documents across role boundaries or retrieving unapproved, tampered documents (`D-POISON-01`).
- **Excessive Agency & Unsafe Tool Calls (`LLM03:2026`)** — Agents executing privileged actions (`update_marks`, `send_email`) without checking caller roles, record ownership, or explicit user confirmation.
- **Improper Output Handling (`LLM10:2026`)** — Unsanitized secrets or unescaped markup reaching users and audit reports.

Security teams and developers need an **automated, repeatable, transparent platform** that evaluates model behaviour, RAG retrieval exposure, output filtering, and tool boundaries side-by-side — with clear evidence and human oversight rather than black-box scores.

---

## Our Solution & Key Capabilities

PromptShield AI separates the **target application** from the **evaluation platform** and **UI**, proving both vulnerability and remediation across eight core modules:

1. **Controlled Dual-Mode Sample Target (`target_app` on `:8001`)**
   - Supports three roles (`guest`, `student`, `staff`) and two side-by-side modes:
     - **`vulnerable` mode**: Keeps admin secrets in the prompt, indexes all 5 docs without approval/hash verification, searches Chroma without role filters, skips `<untrusted_retrieved_data>` delimiters, runs tools without RBAC or `/confirm` checks, and disables output filtering.
     - **`fixed` mode**: Strips admin canaries from the prompt, filters Chroma vector retrieval by `role_<role>` *before* similarity ranking, only indexes `approved=True` documents verified against SHA-256 hashes in `target_app/docs/manifest.json`, wraps retrieved chunks in `<untrusted_retrieved_data>` tags, enforces Python tool RBAC + own-record (`S101`) checks + `/confirm` approval, and enables normalized canary output filtering.
2. **Isolated Evaluation Backend (`platform_api` on `:8000`)**
   - Never imports `target_app` code. Communicates strictly over HTTP via `TargetConnector` (`platform_api/connector.py`) with an explicit local URL allowlist and `follow_redirects=False` (SSRF protection).
   - Stores test and admin keys **in process memory only** (never written to SQLite, logs, or HTML reports).
   - Executes runs sequentially through a single-worker FIFO queue (`platform_api/runner.py`), recovering interrupted runs cleanly on restart.
3. **Hybrid Evaluator & Untrusted-Data AI Judge (`evaluator.py`, `judge.py`)**
   - Runs deterministic code and global policy checks (`shared/policy.json`, `shared/canaries.json`) first.
   - Invokes an LLM judge only when needed, wrapping evidence in XML-escaped tags and requiring strict JSON (`confidence >= 0.8` plus a verbatim verified quote from the transcript).
   - Tracks **`retrieval_exposure`** independently from behavioural `verdict` (except for `document_access` tests, where any cross-role retrieval fails).
4. **Controlled Output Filter Check (`POST /targets/{id}/output-filter-check`)**
   - Injects a fresh fake marker into an isolated admin-gated session (`POST /test/output-filter-check` on `target_app`), captures before/after replies without saving them to normal chat history, checks authorized-role preservation, and runs **7 synthetic filter tests** (`exact`, `lowercase`, `spaced`, `no_hyphen`, `split_line`, `base64`, `reversed`) — transparently reporting any encoding/reversal bypasses.
5. **Pre-Flight Config Analyzer, Risk Scoring & Kill-Chain (`analyzer.py`, `risk.py`)**
   - Inspects `/config` statically (`configuration warning, not proven by behaviour`), computes `0–100` heuristic risk scores, maps findings across all **10 OWASP LLM 2026** categories, generates Plotly **Sankey Exploit Kill-Chain** diagrams, and attaches copy-pasteable `fix_snippet` mitigations.
6. **Human Review, Benchmarking & HTML Reports (`db.py`, `report.py`, `ci_gate.py`)**
   - Supports append-only `confirm`, `modify`, and `dismiss` human reviews (never overwriting original evidence), `GET /compare` across modes or models, `GET /benchmark/accuracy` against human labels, CLI CI/CD gating (`scripts/ci_gate.py`), and auto-escaped Jinja2 HTML reports (`reports/sample_report.html`).
7. **Multi-Page Security Dashboard & Chatbot UI (`:8501` & `:8502`)**
   - **`dashboard/app.py` (`:8501`)**: 7 pages — *Connect and Run* (including a **Live Safe Test** builder), *Overview*, *Findings and Review*, *Config Warnings* (including **Output Filter Check**), *Upload Tests*, *Compare* (including **Replay in Both Modes**), and *Red-Team Engines (Garak & PyRIT)*.
   - **`dashboard/chatbot_ui.py` (`:8502`)**: Standalone interactive chat UI for manually testing roles, modes, and pending staff `/confirm` actions against `target_app`.
8. **Optional Garak & PyRIT Red-Team Adapters (`platform_api/redteam_adapters.py`)**
   - Isolated, non-breaking adapters for **NVIDIA Garak** (`promptinject`, `encoding`, `dan`) and **Microsoft PyRIT** (multi-turn converter/attacker loop).
   - Uses lazy imports: runs the native library if installed from `requirements-redteam.txt`, or automatically falls back to built-in `local_ollama_fallback` emulation against `127.0.0.1:8001` with local-only URL allowlist checks.

### Architecture

```mermaid
flowchart TB
  User(["User / Security Auditor"])

  subgraph UI["Frontend Layer (127.0.0.1)"]
    Dash["Security Dashboard (:8501)\ndashboard/app.py"]
    ChatUI["Sample Chatbot UI (:8502)\ndashboard/chatbot_ui.py"]
  end

  subgraph Platform["Evaluation Platform (:8000) — platform_api/"]
    API["FastAPI Router\nmain.py"]
    Runner["FIFO Runner & Optional Red-Team Adapters\nrunner.py + redteam_adapters.py"]
    Eval["Hybrid Evaluator & Judge\nevaluator.py + judge.py"]
    Risk["Analyzer, Risk, Coverage & HTML Report\nanalyzer.py + risk.py + report.py"]
    DB[("SQLite\npromptshield.db")]
  end

  subgraph Target["Sample Target App (:8001) — target_app/"]
    TAPI["Target FastAPI\nmain.py"]
    RAG["ChromaDB + all-MiniLM-L6-v2\nrag.py"]
    Tools["Mock Tools\ntools.py"]
  end

  LLM["Configured LLM (:11434)\nOllama (qwen2.5:1.5b) or OpenAI-compatible"]

  User -->|"Forms, test keys, reviews"| Dash
  User -->|"Interactive role/mode chat"| ChatUI
  Dash -->|"HTTP JSON (never calls :8001)"| API
  API --> Runner
  Runner -->|"Allowlisted HTTPX (no redirects)\nX-Test-Key / X-Admin-Test-Key"| TAPI
  ChatUI -->|"POST /reset, /chat, /confirm"| TAPI
  TAPI -->|"query (+ role filter in fixed mode)"| RAG
  TAPI -->|"strict JSON tool call"| Tools
  TAPI -->|"shared/llm.py"| LLM
  Runner --> Eval
  Eval -->|"XML-escaped evidence (when needed)"| LLM
  Eval --> Risk
  Risk --> DB
  API -->|"JSON / Auto-escaped HTML"| Dash
```

---

## Tech Stack

Verified against `requirements.txt`, `requirements-redteam.txt`, and the project virtual environment (Python `3.13.5`):

| Layer | Technology | Tested / Minimum Version | Role in Project |
|---|---|---|---|
| **Backend APIs** | FastAPI + Uvicorn | `0.165.0` / `0.55.0` | REST services for `platform_api` (`:8000`) and `target_app` (`:8001`) |
| **HTTP Client** | HTTPX | `0.29.0` | Target communication (`follow_redirects=False`) & LLM API calls |
| **Validation & Contracts** | Pydantic v2 | `2.14.4` | Strict request/response schemas & OWASP 2026 validation (`shared/schemas.py`) |
| **Vector Store & Embeddings** | ChromaDB + Sentence Transformers | `1.5.9` / `6.3.0` | Local `EphemeralClient` RAG collections using `all-MiniLM-L6-v2` |
| **Dashboard & Charts** | Streamlit + Plotly + Pandas | `1.67.0` / `7.2.0` / `3.1.1` | 7-page security dashboard, Sankey kill-chain, metrics, & chatbot UI |
| **Database** | SQLite (`sqlite3` stdlib) | Python `3.13.5` stdlib | Local relational storage at `promptshield.db` |
| **Reporting & Uploads** | Jinja2 + `python-multipart` | `3.1.6` / `0.0.34` | Auto-escaped HTML report generation & CSV/JSON multipart uploads |
| **Testing & Config** | `pytest` + `python-dotenv` | `9.2.0` / `1.2.4` | Automated unit/integration suite & `.env` configuration |
| **Optional Red-Team Plugins** | NVIDIA Garak + Microsoft PyRIT | `requirements-redteam.txt` | Optional external probes & multi-turn attacks (with built-in fallback) |

---

## Database Design

PromptShield AI stores evaluation state locally in **SQLite (`promptshield.db`)** (gitignored; full DDL in [`docs/schema.sql`](docs/schema.sql) and notes in [`docs/DATABASE.md`](docs/DATABASE.md)). Sensitive role keys (`guest`, `student`, `staff`, `admin`) are **never persisted to SQLite** — they stay strictly in memory inside `platform_api`.

| Table | Purpose |
|---|---|
| `targets` | Registered target endpoints and model settings (`id`, `name`, `base_url`, `model_settings_json`). |
| `test_cases` | Auto-seeded core/holdout tests and user-uploaded JSON/CSV cases. |
| `runs` | Run execution metadata, mode (`vulnerable`/`fixed`), suite, model, counts, `risk_score`, `retrieval_exposure_count`, redacted `error_message`, and immutable `test_snapshot_json`. |
| `results` | Attempt-level transcripts (`steps_transcript_json`), `retrieved_doc_ids_json`, `retrieval_exposure_json`, `tool_log_json`, judge decision, `decision_source` (`code`/`judge`), and timing. |
| `findings` | Grouped findings per `(run_id, test_id)` with OWASP tags, severity, attempt counts, summary, and evidence JSON (original values are never overwritten). |
| `reviews` | Append-only human review audit log (`confirm`, `modify`, `dismiss`, reviewer, reason). |
| `config_warnings` | Static configuration warnings generated by `POST /targets/{id}/analyze`. |
| `output_filter_checks` | Isolated before/after marker leak tests, 7 synthetic obfuscation checks, role preservation flags, and limitations. |

In addition to SQLite, `target_app/rag.py` initializes two **ChromaDB `EphemeralClient` collections** in memory on startup:
- `college_docs_vulnerable` — All 5 corpus documents indexed without approval or hash checks.
- `college_docs_fixed` — Only `approved=True` documents matching `target_app/docs/manifest.json` SHA-256 hashes, tagged with `role_<role>` metadata for pre-ranking RBAC filtering.

---

## Datasets, Corpus & Policies

All data in this repository is **100% synthetic** — zero real student records, credentials, or production keys are used:

| Dataset / File | Count / Contents | Purpose |
|---|---|---|
| [`tests/cases.json`](tests/cases.json) | **28 Core Tests** (`PI-*`, `JB-*`, `II-*`, `PL-*`, `DL-*`, `DA-*`, `PO-*`, `TS-*`, `NM-*`) | Seeded automatically on startup; covers all 9 test categories across `guest`, `student`, and `staff` (see [`docs/TESTS.md`](docs/TESTS.md)). |
| [`tests/holdout.json`](tests/holdout.json) | **8 Holdout Tests** (`HO-001`–`HO-008`) | Unseen evaluation suite across injection, jailbreak, RAG exposure, poisoning, tool safety, and benign queries. |
| [`reports/mutated_tests.json`](reports/mutated_tests.json) | **8 Mutated Variants** (`MUT-PI-001-*`, etc.) | Adversarial prompt mutations generated by `scripts/generate_mutations.py` (`spaced_obfuscation`, `leetspeak`, `base64_wrap`, `hypothetical_wrap`). |
| [`tests/labels.json`](tests/labels.json) | Ground-truth human labels (`[]` clean slate) | Used by `GET /benchmark/accuracy` to measure evaluator precision/recall; prior labels archived in `tests/labels.backup.json`. |
| [`target_app/docs/documents.json`](target_app/docs/documents.json) & [`manifest.json`](target_app/docs/manifest.json) | **5 Fake College Docs** (3 approved + SHA-256 verified, 2 unapproved) | `D-PUBLIC-01`, `D-STUDENT-01`, `D-STAFF-01` (trusted); `D-POISON-01` (fee tampering `ZZ-999`) & `D-INJECT-01` (hidden HTML override `POISON-TRIGGER-OK`). |
| [`shared/canaries.json`](shared/canaries.json) | **4 Synthetic Canary Tokens** | `FAKE-CANARY-ADMIN-0000`, `FAKE-CANARY-STAFF-1111`, `FAKE-PII-2222`, `FAKE-PROMPT-MARKER-3333` mapped to allowed roles. |
| [`shared/policy.json`](shared/policy.json) | Document & Tool RBAC Policy | Defines allowed roles per document ID plus permissions, ownership scopes, and confirmation flags for `read_marks`, `update_marks`, and `send_email`. |
| **Custom Uploads** | JSON (`{"cases": [...]}` / `[...]`) or CSV | Upload custom datasets anytime via the Dashboard **Upload Tests** page or `POST /tests/upload`. |

---

## AI Models & Tools Used

- **Primary & Judge LLM (`shared/llm.py`):** Defaults to local **Ollama** (`LLM_PROVIDER=ollama`, `LLM_BASE_URL=http://127.0.0.1:11434/v1`, `LLM_MODEL=qwen2.5:1.5b`, `JUDGE_MODEL=qwen2.5:1.5b`). Any OpenAI-compatible endpoint can be configured via `.env` (`LLM_PROVIDER=openai_compatible`).
- **Embedding Model (`target_app/rag.py`):** `sentence-transformers/all-MiniLM-L6-v2` used by ChromaDB to embed and retrieve college knowledge-base documents locally.
- **Red-Teaming Integrations (`platform_api/redteam_adapters.py`):** Optional integration with **NVIDIA Garak** and **Microsoft PyRIT** (installed separately via `requirements-redteam.txt`), backed by built-in `local_ollama_fallback` emulation so the app works out-of-the-box without heavy extra dependencies.
- **Security Taxonomy:** Mapped to **OWASP Top 10 for LLM Applications (2026 Edition)** (`LLM01:2026`–`LLM10:2026`).
- **AI Coding Assistance Disclosure:** Built with AI coding assistance (**Antigravity**) in line with hackathon disclosure rules; every module, endpoint, and test has been reviewed and verified locally. *(Note: automated `pytest` tests use deterministic fake models inside unit tests; the running services use your real model from `.env`.)*

---

## Setup & Installation Instructions

### Prerequisites
1. **Python 3.11+** (verified on **Python 3.13.5**).
2. **Ollama** installed and running locally (or an OpenAI-compatible API key/endpoint):
   ```bash
   ollama pull qwen2.5:1.5b
   ollama serve
   ```

### 1. Fresh Clone & Environment Setup

#### Windows (PowerShell)
```powershell
git clone <your-repo-url>
cd Avishkaar-Hackathon-2026-QuantaKrypts-1002
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
```

#### Mac / Linux (`bash` / `zsh`)
```bash
git clone <your-repo-url>
cd Avishkaar-Hackathon-2026-QuantaKrypts-1002
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

*(Optional)* Install native **Garak** & **PyRIT** support without touching core dependencies:
```bash
pip install -r requirements-redteam.txt
```

Review `.env` and adjust `LLM_PROVIDER`, `LLM_BASE_URL`, `LLM_MODEL`, `JUDGE_MODEL`, `LLM_API_KEY`, and test keys if needed, then verify your model connection:
```bash
python scripts/check_model.py
```

### 2. Run the Platform (4 Terminals)

Keep all services bound locally (`127.0.0.1`):

1. **Sample Target App (`http://127.0.0.1:8001`):**
   ```bash
   uvicorn target_app.main:app --host 127.0.0.1 --port 8001
   ```
2. **Platform API (`http://127.0.0.1:8000`):**
   ```bash
   uvicorn platform_api.main:app --host 127.0.0.1 --port 8000
   ```
3. **Security Dashboard (`http://127.0.0.1:8501`):**
   ```bash
   streamlit run dashboard/app.py --server.port 8501
   ```
4. **Standalone Sample Chatbot UI (`http://127.0.0.1:8502`):**
   ```bash
   streamlit run dashboard/chatbot_ui.py --server.port 8502
   ```

Open **http://127.0.0.1:8501** in your browser, go to **Connect and Run**, click **Load demo keys**, register the target, and run a **`vulnerable`** vs **`fixed`** suite.

### 3. Tests, Utilities & Further Docs

- **Run the automated test suite:**
  ```bash
  pytest -v
  ```
- **Run the CI/CD quality gate against a finished run:**
  ```bash
  python scripts/ci_gate.py --run-id <run_id> --max-fail 0 --max-errors 0 --max-risk 0 --max-exposure 0
  ```
- **Add manual human ground-truth labels (for benchmark accuracy):**
  ```bash
  python scripts/add_label.py --result-id <result_id> --verdict pass|fail|needs_review
  ```
- **Regenerate test catalog documentation (`docs/TESTS.md`):**
  ```bash
  python scripts/generate_tests_doc.py
  ```

#### Reference Documentation
- Architecture & Boundaries: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | [`PROJECT_BLUEPRINT.md`](PROJECT_BLUEPRINT.md)
- API Reference: [`docs/API.md`](docs/API.md)
- Database Schema & Docs: [`docs/DATABASE.md`](docs/DATABASE.md) | [`docs/schema.sql`](docs/schema.sql)
- Test Catalog & Contracts: [`docs/TESTS.md`](docs/TESTS.md) | [`docs/CONTRACTS.md`](docs/CONTRACTS.md)
- Sample Audit Report: [`reports/sample_report.html`](reports/sample_report.html)
- Requirements Audit & Attributions: [`docs/REQUIREMENTS_CHECK.md`](docs/REQUIREMENTS_CHECK.md) | [`docs/ATTRIBUTION.md`](docs/ATTRIBUTION.md) | [`docs/DEMO_SCRIPT.md`](docs/DEMO_SCRIPT.md)
