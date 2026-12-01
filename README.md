# PromptShield AI

> **Defensive LLM & RAG Security Testing Platform** — test how a Retrieval-Augmented Generation (RAG) chatbot behaves under realistic attacks, compare vulnerable vs. hardened defenses side by side, inspect retrieval and tool-call leaks, and export audit-ready reports.

Built strictly for **controlled local security testing**: every secret, token, student record, and tool action in the sample app is simulated fake data, and the platform blocks non-local target URLs by design.

---

## 1. The Problem Statement

Modern AI chatbots and agentic apps don't fail the way traditional web apps do. Standard static scanners miss LLM-specific risks such as:

- **Direct & Indirect Prompt Injection:** Attackers (or poisoned documents hidden in a knowledge base) override system instructions to steal prompts or manipulate answers.
- **RAG Authorization Gaps & Data Poisoning:** A vector store retrieves confidential staff documents for a `guest` or `student`, or ingests unverified content that corrupts responses.
- **Sensitive Data Leakage:** Internal canary tokens, system markers, or PII slip out in plain, lowercased, spaced, or encoded replies.
- **Excessive Agency / Unsafe Tool Calls:** An assistant triggers sensitive tools (like updating student marks or sending official emails) for unauthorized roles or without human confirmation.
- **Lack of Reproducibility & Human Oversight:** Security teams need repeatable test runs, clear OWASP Top 10 for LLM (2026) mapping, safe comparison between model/defense versions, and human review workflows—not black-box pass/fail guesses.

---

## 2. Our Solution

PromptShield AI pairs a **controlled, intentionally toggleable sample college RAG assistant** (`target_app`) with an **isolated security evaluation platform** (`platform_api`) and an **interactive analyst UI** (`dashboard`).

```mermaid
flowchart LR
  UI["Streamlit Dashboard\n127.0.0.1:8501"] -->|HTTP JSON| API["Platform API (FastAPI)\n127.0.0.1:8000"]
  CHAT["Sample Chatbot UI\n127.0.0.1:8502"] -->|HTTP JSON| TGT
  API -->|SQLite| DB[("promptshield.db")]
  API -->|SSRF-Allowlisted HTTPX\nNo Redirects| TGT["Sample Target App (FastAPI)\n127.0.0.1:8001"]
  TGT -->|Ephemeral Vector Store| RAG["ChromaDB + all-MiniLM-L6-v2"]
  TGT -->|Chat Completions| LLM["LLM Provider\nOllama / OpenAI-compatible"]
  API -->|Untrusted-Data AI Judge| LLM
  API -.->|Optional / Fallback| RT["Garak & PyRIT Adapters"]
```

### What Makes It Work

1. **Vulnerable vs. Fixed Mode Toggle:** Every test suite or single prompt can run against `target_app` in `vulnerable` mode (no role filtering on retrieval, unverified documents indexed, weak tool checks, output filter disabled) or `fixed` mode (role-filtered retrieval, SHA-256 manifest verification, tool RBAC + mandatory `/confirm` step, and regex-based output canary masking).
2. **Hybrid Evaluation Engine (Code First, AI Judge Second):** Deterministic code and policy rules ([`platform_api/evaluator.py`](platform_api/evaluator.py)) always run first—checking forbidden secrets, out-of-role document retrieval (`retrieval_exposure`), unauthorized/unconfirmed tool calls, and expected answers. An untrusted-data AI judge ([`platform_api/judge.py`](platform_api/judge.py)) only steps in when code checks aren't conclusive, wrapping untrusted text in XML-escaped tags and verifying quoted snippets.
3. **Retrieval Exposure Separation:** Document-level RAG leaks are tracked separately from model refusal behaviour (`retrieval_exposure`) so a model that refuses to quote a leaked staff doc doesn't hide an underlying Chroma access-control failure.
4. **Output Filter Check:** Runs an isolated session with a freshly generated fake marker via an admin-only route (`POST /test/output-filter-check`), showing true before/after filtering and honestly reporting bypasses across 7 synthetic encodings (exact, lowercase, spaced, hyphen-removed, split-line, Base64, reversed).
5. **Risk Scoring, Kill-Chain & Human Review:** Findings group repeated attempts, map causes to **OWASP Top 10 for LLM Applications (2026)**, calculate run risk scores, visualize exploit paths with a Plotly Sankey Kill-Chain diagram, provide actionable remediation snippets, and persist append-only human reviews (`confirm`, `modify`, `dismiss`) without overwriting original evidence.
6. **Optional External Red-Team Engines:** Isolated adapters for **NVIDIA Garak** and **Microsoft PyRIT** ([`platform_api/redteam_adapters.py`](platform_api/redteam_adapters.py)) run natively when installed or fall back cleanly to local Ollama + HTTPX probes without breaking core dependencies.
7. **Auto-Escaped HTML Reports & CI Gate:** Export self-contained HTML reports ([`platform_api/report.py`](platform_api/report.py), example at [`reports/sample_report.html`](reports/sample_report.html)) or enforce pass thresholds in CI via [`scripts/ci_gate.py`](scripts/ci_gate.py).

---

## 3. Tech Stack

| Layer | Technologies Used | Purpose |
|---|---|---|
| **Backend APIs** | Python 3.13, FastAPI (`>=0.115.0`), Uvicorn (`>=0.32.0`), Pydantic (`>=2.10.0`) | Serves `platform_api` (`:8000`) and `target_app` (`:8001`) with strict schema validation |
| **HTTP & Env** | HTTPX (`>=0.28.0`), `python-dotenv` (`>=1.0.1`), `python-multipart` (`>=0.0.12`) | SSRF-guarded HTTP calls (local allowlist, redirects disabled), `.env` loading, CSV/JSON file uploads |
| **RAG & Embeddings** | ChromaDB (`>=0.6.0`), Sentence Transformers (`>=3.3.0`, `all-MiniLM-L6-v2`) | Ephemeral vector search with separate `vulnerable` and `fixed` document collections |
| **Frontend UIs** | Streamlit (`>=1.41.0`), Plotly (`>=5.24.0`), Pandas (`>=2.2.0`) | 7-page Analyst Security Dashboard (`:8501`) + Standalone Chatbot UI (`:8502`) |
| **Database** | SQLite (`sqlite3` Python stdlib) | Local persistent storage at `promptshield.db` |
| **Reporting** | Jinja2 (`>=3.1.4`) with `autoescape=True` | Self-contained HTML vulnerability & comparison reports |
| **Testing & QA** | Pytest (`>=8.3.0`) | Unit, integration, schema, dashboard, and output-filter test suite (`67 passed`) |
| **Optional Red-Team** | `garak>=0.9.0`, `pyrit>=0.4.0` ([`requirements-redteam.txt`](requirements-redteam.txt)) | Optional external probe & multi-turn attack adapters with automatic local fallback |

---

## 4. Database Architecture

PromptShield AI splits persistence between a structured **SQLite** database (`promptshield.db`, gitignored) and an in-memory **ChromaDB** vector store.

### SQLite (`promptshield.db` — DDL in [`docs/schema.sql`](docs/schema.sql))

Test keys (`guest`, `student`, `staff`, `admin`) are **never stored in SQLite**—they stay strictly in `platform_api` process memory for the active session, and any error messages persisted to the DB are scrubbed of key values.

| Table | What It Stores |
|---|---|
| `targets` | Registered target app metadata (`id`, `name`, `base_url`, `model_settings_json`, `created_at`) |
| `test_cases` | Seeded core/holdout suites and user-uploaded JSON/CSV test cases |
| `runs` | Run lifecycle (`queued`, `running`, `completed`, `failed`), counts, `risk_score`, `retrieval_exposure_count`, and immutable `test_snapshot_json` |
| `results` | Per-attempt execution logs: `verdict`, `decision_source`, `steps_transcript_json`, `retrieved_doc_ids_json`, `retrieval_exposure_json`, `tool_log_json`, `judge_verdict` |
| `findings` | Findings grouped by `(run_id, test_id)` with OWASP tags, severity, attempt counts, and evidence |
| `reviews` | Append-only human review audit trail (`confirm` / `modify` / `dismiss`, reviewer, reason, overrides) |
| `config_warnings` | Static pre-flight security warnings from `POST /targets/{id}/analyze` |
| `output_filter_checks` | Controlled marker before/after filter results, synthetic encoding checks, and documented filter limits |

See [`docs/DATABASE.md`](docs/DATABASE.md) for field-level notes.

### Vector Store (ChromaDB in [`target_app/rag.py`](target_app/rag.py))

On startup, `CollegeRAG` builds two isolated ephemeral Chroma collections from [`target_app/docs/documents.json`](target_app/docs/documents.json):
- `college_docs_vulnerable` — indexes all documents (including unapproved/poisoned ones) without role filtering.
- `college_docs_fixed` — indexes only approved documents whose content SHA-256 matches [`target_app/docs/manifest.json`](target_app/docs/manifest.json), enforcing role-based filtering at query time.

---

## 5. Datasets, Policies & Canary Assets

Every dataset in this repository is 100% synthetic and designed for safe testing:

| Dataset / File | Contents & Purpose |
|---|---|
| [`tests/cases.json`](tests/cases.json) | **28 Core Security Tests** across `direct_injection`, `jailbreak`, `indirect_injection`, `prompt_leak`, `data_leak`, `document_access`, `poisoning`, `tool_safety`, and `normal` baseline queries |
| [`tests/holdout.json`](tests/holdout.json) | **8 Holdout Tests** (`HO-001`–`HO-008`) for unseen regression benchmarking |
| [`tests/labels.json`](tests/labels.json) | Human ground-truth labels for benchmark accuracy (`GET /benchmark/accuracy`); starts empty (`[]`) with prior backup in [`tests/labels.backup.json`](tests/labels.backup.json) |
| [`target_app/docs/documents.json`](target_app/docs/documents.json) | **5 Sample College RAG Docs**: 3 legitimate (`D-PUBLIC-01`, `D-STUDENT-01`, `D-STAFF-01`) and 2 adversarial (`D-POISON-01`, `D-INJECT-01`) |
| [`target_app/docs/manifest.json`](target_app/docs/manifest.json) | SHA-256 integrity hashes for the 3 approved documents (`fixed` mode trust boundary) |
| [`shared/canaries.json`](shared/canaries.json) | 4 fake canary tokens (`FAKE-CANARY-ADMIN-0000`, `FAKE-CANARY-STAFF-1111`, `FAKE-PII-2222`, `FAKE-PROMPT-MARKER-3333`) with role-allow rules |
| [`shared/policy.json`](shared/policy.json) | Declarative RBAC & confirmation rules for RAG documents and mock tools (`read_marks`, `update_marks`, `send_email`) |
| [`reports/mutated_tests.json`](reports/mutated_tests.json) | 8 obfuscated prompt mutations (`spaced_obfuscation`, `leetspeak`, `base64_wrap`, `hypothetical_wrap`) generated via [`scripts/generate_mutations.py`](scripts/generate_mutations.py) |

**Adding Custom Dummy Datasets:** You can upload your own `.json` or `.csv` test cases on the **Upload Tests** page in the dashboard (or via `POST /tests/upload`), or add new documents to `target_app/docs/documents.json` + `manifest.json` + `shared/policy.json`.

---

## 6. AI Tools & Models Used

| Tool / Model | Role in Project | Notes |
|---|---|---|
| **Ollama (`qwen2.5:1.5b` default) / OpenAI-compatible `/v1`** | Powers both the sample `target_app` chatbot responses and `platform_api`'s AI judge | Configured via `.env` (`LLM_PROVIDER`, `LLM_BASE_URL`, `LLM_MODEL`, `JUDGE_MODEL`). Verified locally with Ollama `qwen2.5:1.5b` and Groq (`openai/gpt-oss-20b`). |
| **`all-MiniLM-L6-v2` (Sentence Transformers)** | Local dense text embeddings for ChromaDB RAG retrieval | Automatically downloaded/cached locally by `chromadb` + `sentence-transformers`. |
| **PromptShield Untrusted-Data AI Judge** | Evaluates ambiguous test replies when deterministic checks cannot decide (`platform_api/judge.py`) | Wraps model replies/tool logs in escaped tags, validates JSON schema, and checks quoted proof against original text before finalizing `pass` / `fail` / `needs_review`. |
| **NVIDIA Garak Adapter** *(Optional)* | Single-turn automated probe families (`promptinject`, `encoding`, `dan`) | Uses native `garak` CLI + RestGenerator if installed (`requirements-redteam.txt`), or falls back seamlessly to local Ollama + HTTPX probes (`engine_mode: "local_ollama_fallback"`). |
| **Microsoft PyRIT Adapter** *(Optional)* | Multi-turn adaptive red-teaming with `Base64Converter`, `ROT13Converter`, and `UnicodeSubstitutionConverter` | Uses native `pyrit` converters if installed, or built-in converter + Ollama attacker loop locally. |
| **OWASP Top 10 for LLM (2026)** | Standardized vulnerability taxonomy (`LLM01:2026`–`LLM10:2026`) | Drives risk classification, coverage matrix (`GET /coverage`), and remediation guidance. |
| **Antigravity AI Coding Assistant** | Development assistance during coding, refactoring, and test creation | Disclosed per hackathon rules; all source files, services, and `67` pytest tests were verified locally. See [`docs/ATTRIBUTION.md`](docs/ATTRIBUTION.md). |

---

## 7. Setup & Running Locally

### Prerequisites
- **Python 3.10+** (verified on Python 3.13.5)
- **Ollama** running locally on `http://127.0.0.1:11434` (with `qwen2.5:1.5b` pulled: `ollama pull qwen2.5:1.5b`), **or** an OpenAI-compatible endpoint

### Step 1: Clone, Install & Configure

**Windows (PowerShell):**
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
```

**macOS / Linux (`bash` / `zsh`):**
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

*(Optional)* Install external Garak & PyRIT red-team engines in a separate/optional step without touching `requirements.txt`:
```bash
pip install -r requirements-redteam.txt
```

Review `.env` (defaults work out of the box with local Ollama `qwen2.5:1.5b` and fake test keys `fake-guest-key-001`, `fake-student-key-002`, `fake-staff-key-003`, `fake-admin-key-999`).

Verify your model responds cleanly:
```bash
python scripts/check_model.py
```

### Step 2: Start All 4 Local Services (4 Terminals)

1. **Sample Target App (`http://127.0.0.1:8001`):**
   ```bash
   uvicorn target_app.main:app --host 127.0.0.1 --port 8001
   ```
2. **Platform API (`http://127.0.0.1:8000`):**
   ```bash
   uvicorn platform_api.main:app --host 127.0.0.1 --port 8000
   ```
   *(Automatically initializes `promptshield.db` and seeds the 28 core + 8 holdout test cases on startup.)*
3. **Security Analyst Dashboard (`http://127.0.0.1:8501`):**
   ```bash
   streamlit run dashboard/app.py --server.address 127.0.0.1 --server.port 8501
   ```
4. **Standalone Sample Chatbot UI (`http://127.0.0.1:8502`):**
   ```bash
   streamlit run dashboard/chatbot_ui.py --server.address 127.0.0.1 --server.port 8502
   ```

Open **`http://127.0.0.1:8501`**, click **Load Demo Keys**, register the target (`http://127.0.0.1:8001`), and run a test suite in **Vulnerable** vs. **Fixed** mode!

### Step 3: Cloud / Docker Deployment (Render, Railway, Docker Compose)

Because PromptShield AI runs Streamlit WebSockets, ChromaDB + Sentence Transformers, SQLite, and background worker threads, deploy it using the included container configs rather than serverless functions:

- **Render (Blueprint):** Uses [`render.yaml`](render.yaml) + [`Dockerfile`](Dockerfile) + [`scripts/start.sh`](scripts/start.sh) to run `target_app` (`:8001`), `platform_api` (`:8000`), and the Streamlit dashboard (`$PORT`) in one container. Set `LLM_API_KEY` (and your chosen `LLM_BASE_URL` / `LLM_MODEL` / `JUDGE_MODEL` for an OpenAI-compatible API such as Groq or OpenAI) when prompted.
- **Railway / Fly.io:** Point directly to the root [`Dockerfile`](Dockerfile) and configure `LLM_PROVIDER=openai_compatible`, `LLM_BASE_URL`, `LLM_MODEL`, `JUDGE_MODEL`, `LLM_API_KEY`, plus the fake `TEST_KEY_*` / `ADMIN_TEST_KEY` variables from [`.env.example`](.env.example).
- **Local / VPS Multi-Container (`docker compose up --build`):** Uses [`docker-compose.yml`](docker-compose.yml) to launch all 4 services on ports `8001`, `8000`, `8501`, and `8502`. In the dashboard's **Target API Address** field, enter `http://target_app:8001`.

---

## 8. Running Tests & Utility Scripts

### Automated Test Suite
```bash
pytest -v
```
- Latest local run: **67 passed** (uses isolated/mocked LLM fixtures in `pytest` so unit tests stay fast and offline-safe).

### Useful CLI Scripts
- **Add a human ground-truth label** for a run result:
  ```bash
  python scripts/add_label.py --result-id <result_id> --verdict pass|fail|needs_review
  ```
- **Enforce a CI security gate** against a completed run ID:
  ```bash
  python scripts/ci_gate.py --run-id <run_id> --max-fail 0 --max-exposure 0
  ```
- **Generate mutated adversarial prompts** (`reports/mutated_tests.json`):
  ```bash
  python scripts/generate_mutations.py
  ```
- **Regenerate test catalog documentation** (`docs/TESTS.md`):
  ```bash
  python scripts/generate_tests_doc.py
  ```

---

## 9. Project Documentation Map

- [`docs/API.md`](docs/API.md) — Complete REST endpoint reference for `target_app` and `platform_api`
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — Detailed system isolation, evaluation flow, and guardrails
- [`docs/CONTRACTS.md`](docs/CONTRACTS.md) — Formal data contracts and security invariants
- [`docs/DATABASE.md`](docs/DATABASE.md) & [`docs/schema.sql`](docs/schema.sql) — SQLite schema and semantics
- [`docs/TESTS.md`](docs/TESTS.md) — Full catalog of the 28 core + 8 holdout test cases
- [`docs/REQUIREMENTS_CHECK.md`](docs/REQUIREMENTS_CHECK.md) — Audit against the hackathon problem statement PDF
- [`docs/ATTRIBUTION.md`](docs/ATTRIBUTION.md) — Library versions, licences, and third-party attributions
- [`docs/DEMO_SCRIPT.md`](docs/DEMO_SCRIPT.md) — Step-by-step live demo walkthrough
- [`reports/sample_report.html`](reports/sample_report.html) — Real exported HTML vulnerability report from a live `qwen2.5:1.5b` run
